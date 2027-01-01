//! The files the processing server reads, and the checks each passes before
//! anything it says is used.
//!
//! Every file is opened once and checked on the open handle, so a check
//! describes the bytes that are then read and not whatever the path names a
//! moment later. Every read is bounded by what the file's consumer accepts.
//!
//! [`Inputs`] holds the signed state: the trust roots, pinned by the digest
//! the operator gives; the Registry, which only moves forward under its own
//! [`VersionGuard`]; the Token Service's working certificates; and the
//! platform policy bundle, which only moves forward under the policy
//! loader's guard and floor record ([`EngineBundleLoader`]). The bundle must
//! have been proved against the Cedar schema that `tatarus-pap` generates
//! from the Registry being served (`POL-021`): a Registry whose tools changed
//! needs a policy bundle signed for them.
//!
//! [`load_node_signer`] reads the node's audit key and the chain that
//! certifies it. A key in a file has none of the protection that hardware
//! custody promises the records it signs, so it is refused when its chain
//! says hardware.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use tatarus_canon::{Limits, ParseAsError, parse_as};
use tatarus_core::{KeyCustody, PodUid, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{KeyError, PublicKey, SignatureAlgorithm};
use tatarus_net::WorkloadIdentity;
use tatarus_pap::{
    BundleLoadError, EngineBundleLoader, PolicyBundleKind, SchemaGenError, generate_policy_schema,
    verify_policy_bundle_envelope,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, LoadError as PolicyLoadError, PlatformFloor,
    PolicySchema, PolicyStore, SchemaError, StoreError, TeamPolicy,
};
use tatarus_registry::{MAX_ENVELOPE_BYTES, Registry, RegistryError};
use tatarus_trust::{
    MAX_STATEMENT_BYTES, NodeChain, RollbackError, TrustRoots, TrustRootsError, VersionGuard,
};
use tatarus_wal::{NodeSigner, SignerError};
use zeroize::Zeroizing;

use crate::deployment::TrustState;

/// The largest trust-roots document, working-certificate set or node chain
/// the server reads. Each is a few kilobytes.
pub const MAX_SMALL_FILE_BYTES: u64 = 1 << 20;

/// Load a strictly decoded, owner-controlled revocation history resource plan.
///
/// # Errors
/// Refuses unreadable, oversized, malformed or unbounded plans.
pub fn load_revocation_journal_budget(
    path: Option<&Path>,
) -> anyhow::Result<tatarus_revocation_state::revocation::JournalBudget> {
    match path {
        Some(path) => {
            let file = tatarus_revocation_state::local_file::open_trusted_read(path)?;
            let bytes = read_rest(file, path, 8192)?;
            let budget: tatarus_revocation_state::revocation::JournalBudget =
                parse_as(&bytes, &Limits::new(8192, 4, 16))?;
            budget.validate()
        }
        None => Ok(Default::default()),
    }
}

/// The length of an Ed25519 seed or public key file: the raw 32 bytes.
pub const KEY_FILE_BYTES: usize = 32;

/// The Registry's version guard, in the state directory.
pub const REGISTRY_VERSION_FILE: &str = "registry-versions.json";

/// The policy loader's version guard, in the state directory. Its floor
/// record sits beside it.
pub const POLICY_VERSION_FILE: &str = "policy-versions.json";

/// A policy bundle envelope is shallow: a payload type, a payload and a few
/// signatures. The limits are the policy loader's own.
const BUNDLE_ENVELOPE_LIMITS: Limits = Limits::new(MAX_STATEMENT_BYTES, 64, 1_000_000);

/// Why a file was not read.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The file could not be opened or read.
    #[error("read {}: {source}", .path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What the operating system said.
        #[source]
        source: io::Error,
    },
    /// The path does not name a regular file.
    #[error("{} is not a regular file", .path.display())]
    NotRegular {
        /// The file.
        path: PathBuf,
    },
    /// The file is larger than its consumer accepts.
    #[error("{} is larger than {limit} bytes", .path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The largest size accepted.
        limit: u64,
    },
    /// A key file is not exactly the length of a key.
    #[error("{} is {found} bytes; a key file holds exactly {KEY_FILE_BYTES}", .path.display())]
    KeyLength {
        /// The file.
        path: PathBuf,
        /// Its length.
        found: u64,
    },
    /// A key file changed length between the check on its handle and the
    /// read.
    #[error("{} changed while it was read", .path.display())]
    Changed {
        /// The file.
        path: PathBuf,
    },
    /// A secret file can be read by someone other than its owner, or is owned
    /// by another user than this process's.
    #[error(
        "{} has mode {mode:03o} and owner {owner}; a secret file must belong to this process's user \
         (uid {expected_owner}) and be readable by it alone (chmod 0600), and a secret that others \
         could read must be rotated",
        .path.display()
    )]
    Exposed {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
        /// Its owner.
        owner: u32,
        /// This process's effective user.
        expected_owner: u32,
    },
    /// A secret file has more than one name, so removing it would not remove
    /// the secret.
    #[error("{} has {links} links; a secret file must have exactly one", .path.display())]
    Links {
        /// The file.
        path: PathBuf,
        /// How many names it has.
        links: u64,
    },
}

impl FileError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

#[derive(Clone, Copy)]
enum InputKind {
    Direct,
    SignedDocument,
}

/// Resolve a Kubernetes projected document, `name -> ..data/name` and
/// `..data -> generation`. Pin the directory handles and open only single
/// components without following links. A concurrent rotation can return an
/// old or new file or fail this reload, but cannot redirect it elsewhere.
fn open_projection(path: &Path, flags: OFlags) -> rustix::io::Result<File> {
    use rustix::fs::{open, openat, readlinkat};
    use rustix::io::Errno;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or(Errno::INVAL)?;
    let directory = flags | OFlags::DIRECTORY;
    let root = open(parent, directory, Mode::empty())?;
    let link = readlinkat(&root, name, Vec::new())?;
    if link.as_bytes() != Path::new("..data").join(name).as_os_str().as_bytes() {
        return Err(Errno::LOOP);
    }
    let target = readlinkat(&root, "..data", Vec::new())?;
    let generation = OsStr::from_bytes(target.as_bytes());
    if Path::new(generation).file_name() != Some(generation) {
        return Err(Errno::LOOP);
    }
    let generation = openat(&root, generation, directory, Mode::empty())?;
    openat(&generation, name, flags, Mode::empty()).map(File::from)
}

/// Opens `path` for reading without waiting on it.
///
/// Opening a named pipe for reading waits until something opens it for
/// writing, and some devices wait too: a path that names one would hang the
/// server's start where it should be refused. The flag changes nothing for a
/// regular file, which is the only kind a caller goes on to read.
fn open_input(path: &Path, kind: InputKind) -> Result<File, FileError> {
    // `NOFOLLOW` refuses a symlink instead of opening whatever it names.
    // `NONBLOCK` refuses a FIFO or device that would wait for a writer.
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW;
    match rustix::fs::open(path, flags, Mode::empty()) {
        Err(rustix::io::Errno::LOOP) if matches!(kind, InputKind::SignedDocument) => {
            open_projection(path, flags)
        }
        result => result.map(File::from),
    }
    .map_err(|errno| FileError::io(path)(io::Error::from(errno)))
}

/// Opens `path` and checks, on the handle, that it is a regular file of at
/// most `limit` bytes.
fn open_regular(path: &Path, limit: u64, kind: InputKind) -> Result<(File, Metadata), FileError> {
    let file = open_input(path, kind)?;
    let metadata = file.metadata().map_err(FileError::io(path))?;
    if !metadata.is_file() {
        return Err(FileError::NotRegular {
            path: path.to_owned(),
        });
    }
    if metadata.len() > limit {
        return Err(FileError::TooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    Ok((file, metadata))
}

/// Reads an opened file to its end, refusing one that grows past `limit`
/// while it is read.
fn read_rest(file: File, path: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(FileError::io(path))?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) > limit {
        return Err(FileError::TooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    Ok(contents)
}

/// Reads a regular document of at most `limit` bytes, including a Kubernetes
/// projection. Private files and keys must use their dedicated readers.
///
/// # Errors
/// Returns [`FileError`] when the file cannot be read, is not a regular file
/// or is larger than `limit`.
pub fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let (file, _) = open_regular(path, limit, InputKind::SignedDocument)?;
    read_rest(file, path, limit)
}

/// Reads a private regular file of at most `limit` bytes.
///
/// The path is opened with `O_NOFOLLOW`. The open descriptor must be a
/// regular file owned by this process's effective user, with no group or
/// other permission bits, and no larger than `limit`. The bytes are read
/// from that descriptor.
///
/// # Errors
/// Returns [`FileError`] when any check fails or the file cannot be read.
pub fn read_private(path: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let (file, metadata) = open_regular(path, limit, InputKind::Direct)?;
    let mode = metadata.mode() & 0o7777;
    let owner = metadata.uid();
    let expected_owner = rustix::process::geteuid().as_raw();
    if mode & 0o077 != 0 || owner != expected_owner {
        return Err(FileError::Exposed {
            path: path.to_owned(),
            mode,
            owner,
            expected_owner,
        });
    }
    read_rest(file, path, limit)
}

/// Reads a raw Ed25519 public key: a file of exactly 32 bytes.
///
/// # Errors
/// Returns [`LoadError::File`] when the file cannot be read or is not 32
/// bytes long, and [`LoadError::Key`] when the bytes are not a public key.
pub fn read_public_key(path: &Path) -> Result<PublicKey, LoadError> {
    let (mut file, _) = open_key_file(path)?;
    let mut bytes = [0_u8; KEY_FILE_BYTES];
    read_exactly(&mut file, path, &mut bytes)?;
    Ok(PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bytes)?)
}

/// Reads a raw Ed25519 seed: a file of exactly 32 bytes that belongs to this
/// process's user, that no one else may read or write, and that has one name.
///
/// The checks are the ones `tatarusctl` applies to its signing keys, with
/// read access by group and others refused as well: a seed that others could
/// read is already theirs. The seed is read straight into memory that is
/// wiped when it is dropped.
///
/// # Errors
/// Returns [`FileError`] when any check fails or the file cannot be read.
pub fn read_seed(path: &Path) -> Result<Zeroizing<[u8; KEY_FILE_BYTES]>, FileError> {
    read_seed_owned_by(path, rustix::process::geteuid().as_raw())
}

/// [`read_seed`], for a file that must belong to `expected_owner`.
///
/// The owner check matters where this process may open files it does not
/// own, as root may: a seed that belongs to another user can be replaced by
/// that user. A test without that privilege cannot give a file away, so it
/// names another owner here instead.
fn read_seed_owned_by(
    path: &Path,
    expected_owner: u32,
) -> Result<Zeroizing<[u8; KEY_FILE_BYTES]>, FileError> {
    let (mut file, metadata) = open_key_file(path)?;
    let mode = metadata.mode() & 0o7777;
    if mode & 0o077 != 0 || metadata.uid() != expected_owner {
        return Err(FileError::Exposed {
            path: path.to_owned(),
            mode,
            owner: metadata.uid(),
            expected_owner,
        });
    }
    if metadata.nlink() != 1 {
        return Err(FileError::Links {
            path: path.to_owned(),
            links: metadata.nlink(),
        });
    }
    let mut seed = Zeroizing::new([0_u8; KEY_FILE_BYTES]);
    read_exactly(&mut file, path, seed.as_mut())?;
    Ok(seed)
}

/// Opens a key file and checks, on the handle, that it is a regular file of
/// exactly [`KEY_FILE_BYTES`].
fn open_key_file(path: &Path) -> Result<(File, Metadata), FileError> {
    let file = open_input(path, InputKind::Direct)?;
    let metadata = file.metadata().map_err(FileError::io(path))?;
    if !metadata.is_file() {
        return Err(FileError::NotRegular {
            path: path.to_owned(),
        });
    }
    if metadata.len() != u64::try_from(KEY_FILE_BYTES).unwrap_or(u64::MAX) {
        return Err(FileError::KeyLength {
            path: path.to_owned(),
            found: metadata.len(),
        });
    }
    Ok((file, metadata))
}

/// Fills `buffer` from `file` and checks that nothing follows, so a key file
/// that changed length after it was opened is refused.
fn read_exactly(file: &mut File, path: &Path, buffer: &mut [u8]) -> Result<(), FileError> {
    let changed = || FileError::Changed {
        path: path.to_owned(),
    };
    file.read_exact(buffer).map_err(|source| {
        if source.kind() == io::ErrorKind::UnexpectedEof {
            changed()
        } else {
            FileError::io(path)(source)
        }
    })?;
    let mut more = [0_u8; 1];
    match file.read(&mut more) {
        Ok(0) => Ok(()),
        Ok(_) => Err(changed()),
        Err(source) => Err(FileError::io(path)(source)),
    }
}

/// Why the signed state was not loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// A file was not read.
    #[error(transparent)]
    File(#[from] FileError),
    /// The trust roots are not the pinned document, or are not well formed.
    #[error("trust roots: {0}")]
    TrustRoots(#[from] TrustRootsError),
    /// The trust roots are for another trust domain than the one configured.
    #[error("the trust roots are for {found}, not {expected}")]
    TrustDomain {
        /// The trust domain configured.
        expected: TrustDomain,
        /// The trust domain of the roots.
        found: TrustDomain,
    },
    /// A version guard could not be opened.
    #[error("version guard {}: {source}", .path.display())]
    Guard {
        /// The state file.
        path: PathBuf,
        /// Why.
        #[source]
        source: RollbackError,
    },
    /// The Registry was refused.
    #[error("registry: {0}")]
    Registry(#[from] RegistryError),
    /// The working certificates are not a JSON array of DSSE envelopes.
    #[error("working certificates: {0}")]
    WorkingCertificates(serde_json::Error),
    /// The working-certificate set is empty, so no credential could verify.
    #[error("the working-certificate set is empty: no credential could verify")]
    NoWorkingCertificates,
    /// The Cedar schema could not be generated from the Registry.
    #[error("the policy schema of registry version {version}: {source}")]
    SchemaGeneration {
        /// The Registry's version.
        version: u64,
        /// Why.
        #[source]
        source: SchemaGenError,
    },
    /// The policy bundle envelope is not well formed.
    #[error("policy bundle: {0}")]
    BundleEnvelope(ParseAsError),
    /// The policy bundle was refused.
    #[error("policy bundle: {0}")]
    Bundle(#[from] BundleLoadError),
    /// The bundle is a standalone team bundle, not a platform bundle.
    #[error("policy bundle: a platform bundle is required, with the floor and every team")]
    NotPlatformBundle,
    /// A valid signature cannot select a different floor for this pilot.
    #[error("policy bundle: expected the exact Release 1a platform floor")]
    ReleaseFloorMismatch,
    /// The bundle uses annotation semantics this Engine does not implement.
    #[error("policy bundle: annotation semantics {found} is not {ANNOTATION_SEMANTICS}")]
    AnnotationSemantics {
        /// The bundle's.
        found: u32,
    },
    /// The bundle was proved against another schema than the one the Registry
    /// being served generates (`POL-021`).
    #[error(
        "policy bundle version {bundle_version} was proved against another Cedar schema than the one \
         registry version {registry_version} generates; sign a bundle for this Registry's tools"
    )]
    SchemaMismatch {
        /// The Registry's version.
        registry_version: u64,
        /// The bundle's version.
        bundle_version: u64,
    },
    /// The bundle's schema text is not a valid policy schema.
    #[error("policy bundle schema: {0}")]
    Schema(#[from] SchemaError),
    /// A policy in the bundle did not load.
    #[error("policy bundle: the policies of {owner}: {source}")]
    Policy {
        /// The floor, or the team's namespace.
        owner: String,
        /// Why.
        #[source]
        source: PolicyLoadError,
    },
    /// The floor and teams do not make a policy store.
    #[error("policy bundle: {0}")]
    Store(#[from] StoreError),
    /// The policy loader accepted another bundle than the one read here.
    #[error("the policy loader accepted another payload than the one read")]
    PolicyDigest,
    /// A key is not a valid key.
    #[error("key: {0}")]
    Key(#[from] KeyError),
    /// The node chain is not a JSON node chain.
    #[error("node chain: {0}")]
    NodeChain(serde_json::Error),
    /// The node signer was refused.
    #[error("node signer: {0}")]
    Signer(#[from] SignerError),
    /// The node chain certifies the audit key for another workload than the
    /// one this node presents.
    #[error(
        "the node chain certifies the audit key for {chain}, but this workload is {workload}; every \
         write-ahead log replica would refuse its records"
    )]
    NodeOfAnotherWorkload {
        /// The workload the chain names.
        chain: SpiffeId,
        /// The workload this node presents.
        workload: SpiffeId,
    },
    /// The node chain certifies the audit key for another pod than the one
    /// this node's certificate names.
    #[error(
        "the node chain certifies the audit key for pod {chain}, but this workload's certificate \
         names {}; every write-ahead log replica would refuse its records",
        workload.as_ref().map_or("no pod", PodUid::as_str)
    )]
    NodeOfAnotherPod {
        /// The pod the chain names.
        chain: PodUid,
        /// The pod this node's certificate names, if any.
        workload: Option<PodUid>,
    },
}

/// Where the signed state is, and the digest that pins the trust roots.
#[derive(Debug, Clone)]
pub struct InputPaths {
    /// The signed trust-roots document.
    pub trust_roots: PathBuf,
    /// The SHA-256 the trust-roots document must have.
    pub trust_roots_sha256: Sha256Digest,
    /// The signed Registry envelope.
    pub registry: PathBuf,
    /// The Token Service's published working certificates: a JSON array of
    /// DSSE envelopes.
    pub working_certificates: PathBuf,
    /// The signed platform policy bundle envelope.
    pub policy_bundle: PathBuf,
    /// A directory only this service's user can write, which survives a
    /// restart: the version guards and the floor record live here.
    pub state_directory: PathBuf,
}

/// The signed state, the guards that keep it moving forward, and the
/// policy bundle the Engine runs.
#[derive(Debug)]
pub struct Inputs {
    paths: InputPaths,
    trust_domain: TrustDomain,
    registry_guard: Arc<VersionGuard>,
    policy: std::sync::Mutex<PolicyState>,
}

#[derive(Debug)]
struct PolicyState {
    loader: EngineBundleLoader,
    /// Payload digest of the bundle currently installed in the live Engine.
    installed_digest: Sha256Digest,
    /// Platform floor version currently installed in the live Engine.
    installed_version: BundleVersion,
    /// The schema text the running bundle was proved against.
    installed_schema: String,
}

/// A verified replacement policy bundle staged for `SIGHUP` hot reload,
/// before either the persisted policy version guard or the live Engine swaps.
#[derive(Debug)]
pub struct StagedPolicy {
    store: PolicyStore,
    envelope: Envelope,
    roots: TrustRoots,
    digest: Sha256Digest,
    schema: String,
    version: BundleVersion,
}

impl StagedPolicy {
    /// The staged platform policy bundle version.
    #[must_use]
    pub const fn version(&self) -> BundleVersion {
        self.version
    }

    /// Borrow the verified [`PolicyStore`] before committing.
    #[must_use]
    pub const fn store(&self) -> &PolicyStore {
        &self.store
    }

    /// Consume the staged bundle to extract the [`PolicyStore`] after commit.
    #[must_use]
    pub fn into_store(self) -> PolicyStore {
        self.store
    }

    /// Extract the installed metadata needed to record live publication after
    /// the Engine swaps in `store`.
    pub(crate) fn installed_meta(&self) -> (Sha256Digest, BundleVersion, String) {
        (self.digest, self.version, self.schema.clone())
    }
}

/// Staged trust state and optional replacement policy bundle read together on `SIGHUP`.
#[derive(Debug)]
pub struct StagedReload {
    /// Verified trust roots, staged Registry, and working certificates (empty if deferred).
    pub trust: TrustState,
    /// Replacement policy bundle when the on-disk policy bundle changed (or schema advanced).
    pub policy: Option<StagedPolicy>,
}

/// What [`Inputs::open`] hands the deployment.
#[derive(Debug)]
pub struct Loaded {
    /// The trust the deployment starts with.
    pub trust: TrustState,
    /// The policy store the Engine starts with.
    pub policy: PolicyStore,
}

impl Inputs {
    /// Open the gateway revocation stream against the same durable state as the Registry.
    ///
    /// # Errors
    /// Returns an error if the stream, keys or retained history are invalid.
    pub fn revocation_replica(
        &self,
        cluster: &str,
        entry_key: tatarus_crypto::PublicKey,
        freshness_key: tatarus_crypto::PublicKey,
    ) -> anyhow::Result<tatarus_revocation_state::revocation::Replica> {
        self.revocation_replica_with_budget(cluster, entry_key, freshness_key, Default::default())
    }

    /// Open the retained revocation stream using an explicit finite history plan.
    ///
    /// # Errors
    /// Refuses an invalid budget, keys, stream or retained checkpoint.
    pub fn revocation_replica_with_budget(
        &self,
        cluster: &str,
        entry_key: tatarus_crypto::PublicKey,
        freshness_key: tatarus_crypto::PublicKey,
        budget: tatarus_revocation_state::revocation::JournalBudget,
    ) -> anyhow::Result<tatarus_revocation_state::revocation::Replica> {
        tatarus_revocation_state::revocation::Replica::retained_with_budget(
            cluster,
            entry_key,
            freshness_key,
            Arc::clone(&self.registry_guard),
            budget,
        )
    }

    /// Reads and checks the signed state, for a server in `trust_domain`.
    ///
    /// Both the Registry's guard and the policy loader's guard and floor record
    /// advance only after the working certificates, generated Cedar schema, and
    /// policy store have all been verified, so a failed startup never advances
    /// persisted rollback state (`N1`).
    ///
    /// # Errors
    /// Returns [`LoadError`] for the first file or check that fails.
    pub fn open(
        paths: InputPaths,
        trust_domain: TrustDomain,
        now: UnixMillis,
    ) -> Result<(Self, Loaded), LoadError> {
        let roots = load_roots(&paths, &trust_domain)?;
        let registry_guard = open_guard(&paths.state_directory.join(REGISTRY_VERSION_FILE))?;
        let policy_state = paths.state_directory.join(POLICY_VERSION_FILE);
        let mut policy =
            EngineBundleLoader::open(trust_domain.clone(), roots.clone(), &policy_state)?;
        let trust = load_trust_staged(&paths, roots, &registry_guard, now)?;
        let schema = registry_schema(&trust.registry)?;

        let bytes = read_file(
            &paths.policy_bundle,
            u64::try_from(MAX_STATEMENT_BYTES).unwrap_or(u64::MAX),
        )?;
        let envelope: Envelope =
            parse_as(&bytes, &BUNDLE_ENVELOPE_LIMITS).map_err(LoadError::BundleEnvelope)?;
        let (store, digest) = build_policy_store(&envelope, &trust, &schema, &trust_domain, now)?;
        let version = store.floor_version();
        // Only now do the guards advance: everything this server needs from the
        // Registry, working certificates and policy bundle is already in hand,
        // so a refusal leaves nothing half accepted that the server would run.
        policy.apply_envelope(&envelope, now)?;
        if policy
            .active()
            .map(tatarus_pap::ActiveBundle::payload_digest)
            != Some(digest)
        {
            return Err(LoadError::PolicyDigest);
        }
        trust.registry.commit(&registry_guard)?;
        Ok((
            Self {
                paths,
                trust_domain,
                registry_guard: Arc::new(registry_guard),
                policy: std::sync::Mutex::new(PolicyState {
                    loader: policy,
                    installed_digest: digest,
                    installed_version: version,
                    installed_schema: schema.text().to_owned(),
                }),
            },
            Loaded {
                trust,
                policy: store,
            },
        ))
    }

    /// Reads and verifies the trust roots, Registry and working certificates
    /// for `SIGHUP` without advancing the persisted Registry version guard.
    ///
    /// Callers that run additional deployment checks (such as live working-key
    /// refresh or security-adapter Registry binding checks) must validate the
    /// returned [`TrustState`] and then call [`Self::commit_registry`] only
    /// once every check has succeeded (`N1`).
    ///
    /// # Errors
    /// Returns [`LoadError`] for the first file or check that fails.
    pub fn reload_trust_staged(&self, now: UnixMillis) -> Result<TrustState, LoadError> {
        let roots = load_roots(&self.paths, &self.trust_domain)?;
        let trust = load_trust_staged(&self.paths, roots, &self.registry_guard, now)?;
        let schema = registry_schema(&trust.registry)?;
        let policy = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if schema.text() != policy.installed_schema {
            return Err(LoadError::SchemaMismatch {
                registry_version: trust.registry.version(),
                bundle_version: policy.installed_version.0,
            });
        }
        Ok(trust)
    }

    /// Reads and verifies the trust roots and staged Registry for `SIGHUP`
    /// without requiring a static working-certificates file (`R2-M4`).
    ///
    /// Used when `--refresh-working-certificates` is active so a Registry or
    /// trust-roots update can be installed even during a Token Service outage
    /// by retaining still-valid live working certificates until refresh recovers.
    ///
    /// # Errors
    /// Returns [`LoadError`] if roots, Registry verification, or schema check fails.
    pub fn reload_trust_policy_staged(&self, now: UnixMillis) -> Result<TrustState, LoadError> {
        let roots = load_roots(&self.paths, &self.trust_domain)?;
        let bytes = read_file(
            &self.paths.registry,
            u64::try_from(MAX_ENVELOPE_BYTES).unwrap_or(u64::MAX),
        )?;
        let registry = Registry::load_staged(&bytes, &roots, &self.registry_guard, now)?;
        let schema = registry_schema(&registry)?;
        let policy = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if schema.text() != policy.installed_schema {
            return Err(LoadError::SchemaMismatch {
                registry_version: registry.version(),
                bundle_version: policy.installed_version.0,
            });
        }
        Ok(TrustState {
            registry: Arc::new(registry),
            roots,
            working_certificates: Vec::new(),
        })
    }

    /// Reads and verifies trust roots, staged Registry, and the on-disk policy
    /// bundle together for live `SIGHUP` hot reload without advancing any
    /// persisted version guard.
    ///
    /// When the policy bundle file has not changed relative to the bundle
    /// currently installed in the live Engine and matches the staged Registry's
    /// generated Cedar schema, [`StagedReload::policy`] is `None`. When either
    /// the policy bundle or the Registry schema changed, the on-disk policy
    /// bundle is verified against the staged Registry's schema (`POL-021`),
    /// `RELEASE_1A_FLOOR`, and version monotonicity before returning
    /// `Some(StagedPolicy)`.
    ///
    /// # Errors
    /// Returns [`LoadError`] if roots, Registry, working certificates (when
    /// `require_working_certs` is true), or the policy bundle fails verification.
    pub fn reload_trust_and_policy_staged(
        &self,
        now: UnixMillis,
        require_working_certs: bool,
    ) -> Result<StagedReload, LoadError> {
        let roots = load_roots(&self.paths, &self.trust_domain)?;
        let trust = if require_working_certs {
            load_trust_staged(&self.paths, roots, &self.registry_guard, now)?
        } else {
            let bytes = read_file(
                &self.paths.registry,
                u64::try_from(MAX_ENVELOPE_BYTES).unwrap_or(u64::MAX),
            )?;
            let registry = Registry::load_staged(&bytes, &roots, &self.registry_guard, now)?;
            TrustState {
                registry: Arc::new(registry),
                roots,
                working_certificates: Vec::new(),
            }
        };
        let schema = registry_schema(&trust.registry)?;
        let bytes = read_file(
            &self.paths.policy_bundle,
            u64::try_from(MAX_STATEMENT_BYTES).unwrap_or(u64::MAX),
        )?;
        let envelope: Envelope =
            parse_as(&bytes, &BUNDLE_ENVELOPE_LIMITS).map_err(LoadError::BundleEnvelope)?;
        let (store, digest) =
            build_policy_store(&envelope, &trust, &schema, &self.trust_domain, now)?;

        let policy_guard = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let unchanged = policy_guard.installed_digest == digest
            && policy_guard.installed_schema == schema.text();
        if unchanged {
            return Ok(StagedReload {
                trust,
                policy: None,
            });
        }
        let version = store.floor_version();
        let staged_roots = trust.roots.clone();
        Ok(StagedReload {
            trust,
            policy: Some(StagedPolicy {
                store,
                envelope,
                roots: staged_roots,
                digest,
                schema: schema.text().to_owned(),
                version,
            }),
        })
    }

    /// Persists a staged policy bundle in the policy version guard and floor
    /// record using the staged trust roots, without yet marking the bundle as
    /// installed in the live Engine.
    ///
    /// Call [`Self::mark_policy_installed`] only after all remaining commit
    /// steps (Registry version guard and live Engine replacement) succeed so a
    /// failed reload stays retryable with the same files.
    ///
    /// # Errors
    /// Returns [`LoadError`] if the policy loader's version guard or floor
    /// anchor rejects or cannot persist the bundle.
    pub fn commit_policy_guard(
        &self,
        staged: &StagedPolicy,
        now: UnixMillis,
    ) -> Result<(), LoadError> {
        let mut policy = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        policy
            .loader
            .apply_envelope_with_roots(&staged.envelope, &staged.roots, now)?;
        if policy
            .loader
            .active()
            .map(tatarus_pap::ActiveBundle::payload_digest)
            != Some(staged.digest)
        {
            return Err(LoadError::PolicyDigest);
        }
        Ok(())
    }

    /// Records that `digest`/`version`/`schema` has been installed in the live
    /// Decision Engine after commit succeeded.
    pub fn mark_policy_installed(
        &self,
        digest: Sha256Digest,
        version: BundleVersion,
        schema: String,
    ) {
        let mut policy = self
            .policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        policy.installed_digest = digest;
        policy.installed_version = version;
        policy.installed_schema = schema;
    }

    /// Persists a staged policy bundle in the policy version guard and floor
    /// record and marks it installed.
    ///
    /// # Errors
    /// Returns [`LoadError`] if the policy loader's version guard or floor
    /// anchor rejects or cannot persist the bundle.
    pub fn commit_policy(&self, staged: &StagedPolicy, now: UnixMillis) -> Result<(), LoadError> {
        self.commit_policy_guard(staged, now)?;
        let (digest, version, schema) = staged.installed_meta();
        self.mark_policy_installed(digest, version, schema);
        Ok(())
    }

    /// Persists a staged [`Registry`] version in the Registry version guard.
    ///
    /// # Errors
    /// Returns [`LoadError::Registry`] if the guard rejects or cannot persist
    /// the version.
    pub fn commit_registry(&self, registry: &Registry) -> Result<(), LoadError> {
        registry.commit(&self.registry_guard)?;
        Ok(())
    }

    /// Reads the trust roots, the Registry and the working certificates
    /// again, with the checks [`Self::open`] applies, for `SIGHUP`.
    ///
    /// The policy bundle is not read again: the running bundle stays, and a
    /// Registry whose tools need another schema than the one it was proved
    /// against—or whose working-certificate set is missing or invalid—is
    /// refused before the Registry version guard advances (`N1`).
    ///
    /// # Errors
    /// Returns [`LoadError`] for the first file or check that fails.
    pub fn reload_trust(&self, now: UnixMillis) -> Result<TrustState, LoadError> {
        let trust = self.reload_trust_staged(now)?;
        self.commit_registry(&trust.registry)?;
        Ok(trust)
    }

    /// The version of the policy bundle the Engine runs.
    #[must_use]
    pub fn policy_version(&self) -> Option<BundleVersion> {
        Some(
            self.policy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .installed_version,
        )
    }

    /// The trust domain the state is for.
    #[must_use]
    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }
}

fn open_guard(path: &Path) -> Result<VersionGuard, LoadError> {
    VersionGuard::open(path).map_err(|source| LoadError::Guard {
        path: path.to_owned(),
        source,
    })
}

fn load_roots(paths: &InputPaths, trust_domain: &TrustDomain) -> Result<TrustRoots, LoadError> {
    let bytes = read_file(&paths.trust_roots, MAX_SMALL_FILE_BYTES)?;
    let roots = TrustRoots::load(&bytes, &paths.trust_roots_sha256)?;
    if roots.trust_domain() != trust_domain {
        return Err(LoadError::TrustDomain {
            expected: trust_domain.clone(),
            found: roots.trust_domain().clone(),
        });
    }
    Ok(roots)
}

fn load_trust_staged(
    paths: &InputPaths,
    roots: TrustRoots,
    guard: &VersionGuard,
    now: UnixMillis,
) -> Result<TrustState, LoadError> {
    let bytes = read_file(
        &paths.registry,
        u64::try_from(MAX_ENVELOPE_BYTES).unwrap_or(u64::MAX),
    )?;
    let registry = Registry::load_staged(&bytes, &roots, guard, now)?;
    let bytes = read_file(&paths.working_certificates, MAX_SMALL_FILE_BYTES)?;
    let working_certificates: Vec<Envelope> =
        serde_json::from_slice(&bytes).map_err(LoadError::WorkingCertificates)?;
    if working_certificates.is_empty() {
        return Err(LoadError::NoWorkingCertificates);
    }
    Ok(TrustState {
        registry: Arc::new(registry),
        roots,
        working_certificates,
    })
}

fn registry_schema(registry: &Registry) -> Result<PolicySchema, LoadError> {
    generate_policy_schema(registry).map_err(|source| LoadError::SchemaGeneration {
        version: registry.version(),
        source,
    })
}

/// Verifies the bundle and builds the policy store it describes, with the
/// checks and the loading the policy loader applies, and the check that the
/// bundle was proved against `schema`. Nothing here changes state.
fn build_policy_store(
    envelope: &Envelope,
    trust: &TrustState,
    schema: &PolicySchema,
    trust_domain: &TrustDomain,
    now: UnixMillis,
) -> Result<(PolicyStore, Sha256Digest), LoadError> {
    let (document, verified) = verify_policy_bundle_envelope(envelope, &trust.roots, now)?;
    if document.annotation_semantics != ANNOTATION_SEMANTICS {
        return Err(LoadError::AnnotationSemantics {
            found: document.annotation_semantics,
        });
    }
    let PolicyBundleKind::Platform {
        floor_cedar, teams, ..
    } = document.kind
    else {
        return Err(LoadError::NotPlatformBundle);
    };
    // Verify the signature first. Check exact source bytes before the
    // rollback guard or persisted floor can advance, including on first boot.
    if floor_cedar.as_bytes() != tatarus_policy::RELEASE_1A_FLOOR.as_bytes() {
        return Err(LoadError::ReleaseFloorMismatch);
    }
    if document.policy_schema != schema.text() {
        return Err(LoadError::SchemaMismatch {
            registry_version: trust.registry.version(),
            bundle_version: document.version,
        });
    }
    let version = BundleVersion(document.version);
    let bundle_schema = PolicySchema::parse(&document.policy_schema)?;
    let floor = PlatformFloor::load(&BundleSource {
        annotation_semantics: document.annotation_semantics,
        version,
        schema: &bundle_schema,
        policies: &floor_cedar,
    })
    .map_err(|source| LoadError::Policy {
        owner: "the platform floor".to_owned(),
        source,
    })?;
    let mut loaded = Vec::with_capacity(teams.len());
    for team in teams {
        let policy = TeamPolicy::load(
            team.namespace.clone(),
            &BundleSource {
                annotation_semantics: document.annotation_semantics,
                version,
                schema: &bundle_schema,
                policies: &team.cedar,
            },
        )
        .map_err(|source| LoadError::Policy {
            owner: format!("team {}", team.namespace.as_str()),
            source,
        })?;
        loaded.push(policy);
    }
    let store = PolicyStore::new(trust_domain.clone(), floor, loaded)?;
    Ok((store, verified.payload_digest()))
}

/// Reads the node's audit key from `seed` and its chain from `chain`, and
/// checks that the chain certifies the key at `now` under `roots`.
///
/// # Errors
/// Returns [`LoadError`] when a file is refused, the chain does not certify
/// the key, or the chain claims hardware custody for a key held in a file.
pub fn load_node_signer(
    seed: &Path,
    chain: &Path,
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<NodeSigner, LoadError> {
    load_node_and_audit_signer(seed, chain, roots, now).map(|(signer, _)| signer)
}

/// Like [`load_node_signer`], also returning the exact same verified
/// `Arc<dyn Signer>` so the WAL recorder and receipt spool rotate atomically
/// from a single verified file read without TOCTOU or split-brain keys.
///
/// # Errors
/// Returns [`LoadError`] when a file is refused, the chain does not certify
/// the key, or the chain claims hardware custody for a key held in a file.
pub fn load_node_and_audit_signer(
    seed: &Path,
    chain: &Path,
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<(NodeSigner, Arc<dyn tatarus_crypto::Signer>), LoadError> {
    let seed = read_seed(seed)?;
    let key: Arc<dyn tatarus_crypto::Signer> =
        Arc::new(tatarus_revocation_state::signing_key_from_seed(&seed)?);
    let bytes = read_file(chain, MAX_SMALL_FILE_BYTES)?;
    let chain: NodeChain = serde_json::from_slice(&bytes).map_err(LoadError::NodeChain)?;
    let signer = NodeSigner::new(Arc::clone(&key), KeyCustody::Evaluation, chain, roots, now)?;
    Ok((signer, key))
}

/// Refuses an audit key that `workload` could not write records with.
///
/// A write-ahead log replica takes a record only from the workload its
/// key's certificate names, and only from the pod that certificate names
/// where it names one. A node whose chain names another workload or pod
/// would start, answer Envoy and then fail every call at its intent; this
/// says why before anything is served.
///
/// # Errors
/// Returns [`LoadError::NodeOfAnotherWorkload`] or
/// [`LoadError::NodeOfAnotherPod`].
pub fn check_node_identity(
    signer: &NodeSigner,
    workload: &WorkloadIdentity,
) -> Result<(), LoadError> {
    if signer.subject() != workload.spiffe_id() {
        return Err(LoadError::NodeOfAnotherWorkload {
            chain: signer.subject().clone(),
            workload: workload.spiffe_id().clone(),
        });
    }
    if let Some(pod) = signer.writer().pod_uid()
        && workload.pod_uid() != Some(pod)
    {
        return Err(LoadError::NodeOfAnotherPod {
            chain: pod.clone(),
            workload: workload.pod_uid().cloned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    use super::*;

    #[test]
    fn revocation_history_plans_are_explicit_bounded_and_owner_controlled() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revocation-budget.json");
        let write = |bytes: &[u8]| std::fs::write(&path, bytes);
        assert_eq!(load_revocation_journal_budget(None)?.max_entries, 63_200);
        write(br#"{"max_entries":45200,"reserved_bytes":370278400}"#)?;
        assert_eq!(
            load_revocation_journal_budget(Some(&path))?.max_entries,
            45_200
        );
        write(br#"{"max_entries":45200,"reserved_bytes":8192}"#)?;
        assert!(load_revocation_journal_budget(Some(&path)).is_err());
        write(br#"{"max_entries":45200,"reserved_bytes":370278400,"ignore":true}"#)?;
        assert!(load_revocation_journal_budget(Some(&path)).is_err());
        write(br#"{"max_entries":45200,"reserved_bytes":370278400}"#)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
        assert!(load_revocation_journal_budget(Some(&path)).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let link = dir.path().join("budget-link.json");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(load_revocation_journal_budget(Some(&link)).is_err());
        write(&[b' '; 8193])?;
        let error = load_revocation_journal_budget(Some(&path)).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<FileError>(),
            Some(FileError::TooLarge { limit: 8192, .. })
        ));
        Ok(())
    }

    /// A seed file of this process's user that only it can read.
    fn private_seed(dir: &Path) -> PathBuf {
        let path = dir.join("seed");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&[7_u8; KEY_FILE_BYTES]).unwrap();
        path
    }

    /// Mode 0600 and one name are not enough: the seed must also belong to
    /// this process's user. Where the test may give the file away (as
    /// root), it does, and `read_seed` itself refuses the file.
    #[test]
    fn a_seed_that_belongs_to_another_user_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = private_seed(dir.path());
        let me = rustix::process::geteuid().as_raw();
        assert!(read_seed_owned_by(&path, me).is_ok());

        let other = me.wrapping_add(1);
        let refused = read_seed_owned_by(&path, other).err();
        assert!(
            matches!(
                refused,
                Some(FileError::Exposed { mode: 0o600, owner, expected_owner, .. })
                    if owner == me && expected_owner == other
            ),
            "{refused:?}"
        );

        if me == 0 {
            std::os::unix::fs::chown(&path, Some(65_534), None).unwrap();
            let refused = read_seed(&path).err();
            assert!(
                matches!(
                    refused,
                    Some(FileError::Exposed {
                        mode: 0o600,
                        owner: 65_534,
                        expected_owner: 0,
                        ..
                    })
                ),
                "{refused:?}"
            );
        }
    }
}
