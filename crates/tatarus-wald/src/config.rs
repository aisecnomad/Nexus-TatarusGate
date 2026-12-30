//! The replica's configuration, and everything built from it before the first request.
//!
//! # What is trusted, and from where
//!
//! The configuration file has no member that names a writer, a resolver or a reader, so the
//! grants cannot be written into it:
//!
//! - **Trust roots**: the file must hash to `trust_roots_sha256`, which an operator pins out of
//!   band. The access document and every node certificate chain are verified against them.
//! - **Access document**: a file signed by a platform administrator that names the replicas of
//!   one deployment's log and which workload may write which kind of statement, resolve an
//!   unknown outcome, or read ([`SignedAccess`]). The grants the replica applies are the ones in
//!   that file.
//! - **Which document**: the document must name `deployment` and this replica's own SPIFFE ID,
//!   which comes from its certificate. A document signed for another log, or for other
//!   replicas, is refused.
//! - **Which version**: a document older than the newest this replica accepted is refused,
//!   across restarts ([`VersionGuard`], under `state_dir`). An administrator removes a writer by
//!   signing a higher version and sending `SIGHUP` (or restarting). Until that reload the replica
//!   keeps applying the grants it started with. The document that still named the writer cannot
//!   be put back.
//! - **The Workload API**: the process takes its identity, and the trust bundle it verifies
//!   every peer against, from whoever listens on the agent's socket. `spire_agent_uid` is
//!   required with it, so that the listener's account is checked.
//!
//! # What the configuration file is trusted for
//!
//! The file still decides which roots are pinned, where the version state is and which
//! deployment the replica serves. Whoever can replace it can pin roots of their own and sign a
//! document under them, point `state_dir` at an empty directory and start on an old document,
//! or name another deployment. The process reads the file only when its own account owns it
//! and nobody else can write it, and that account can write the log directly, so the file is
//! as trusted as the account. What the signed document removes is the grant as an editable
//! setting: a change to who may write is a signature and a version, and not a line in a file
//! that a deployment tool templates.
//!
//! Every struct refuses unknown members: a misspelt setting is an error and not a default.
//!
//! # What changes need a restart
//!
//! The access document is read at start and again on `SIGHUP`. A reload uses the same
//! signature, deployment, replica and version-guard checks. A failed reload keeps the grants
//! already in force. A document that names `not_before` / `not_after` is refused outside that
//! window, including while the replica is running.

use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, Sha256Digest, SpiffeId, SystemClock};
use tatarus_net::{
    IdentityPaths, IdentitySource, ServerLimits, ServerTls, ServerTlsPolicy, ShutdownReport,
    server_config,
};
use tatarus_revocation_state::local_file;
use tatarus_trust::{TrustRoots, VersionGuard};
use tatarus_wal::store::{StoreOpenReport, default_log_options};
use tatarus_wal::{PublishedAccess, ReplicaConfig, SignedAccess, WalStore};
use tokio::net::TcpListener;

/// The largest configuration file. A file this large is not a configuration.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// The largest trust roots or access document file.
const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
/// Where the highest accepted access document version is kept, under `state_dir`.
const VERSION_STATE: &str = "wal-replica-versions.json";
const RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const WORKLOAD_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a stopping replica lets a request in flight finish. An append is bounded by the
/// replica's request timeout, so a second past it every handler has returned or been dropped;
/// the transport's default of ten minutes is for nodes that hold long streams.
const SHUTDOWN_MARGIN: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PemFiles {
    certificate_chain: PathBuf,
    private_key: PathBuf,
    trust_bundle: PathBuf,
}

impl PemFiles {
    fn load(&self) -> Result<Arc<IdentitySource>> {
        let paths = IdentityPaths {
            certificate_chain: self.certificate_chain.clone(),
            private_key: self.private_key.clone(),
            trust_bundle: self.trust_bundle.clone(),
        };
        IdentitySource::from_files_pinned(paths, Arc::new(SystemClock))
            .context("load the workload identity files")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadFiles {
    workload_api_socket: PathBuf,
    spiffe_id: SpiffeId,
    /// The account the SPIRE agent runs as. Required: see [`WorkloadFiles::peer_policy`].
    #[serde(default)]
    spire_agent_uid: Option<u32>,
    /// The group the agent must run as as well. It narrows `spire_agent_uid` and cannot stand
    /// in for it.
    #[serde(default)]
    spire_agent_gid: Option<u32>,
}

impl WorkloadFiles {
    /// Who the SPIRE agent must be.
    ///
    /// The agent hands this process its private key, its certificate and the trust bundle that
    /// every writer is verified against. Whatever listens on the socket can therefore make the
    /// replica anyone, and make it believe anyone, so the account of the listener is checked
    /// against the kernel's record of it before a byte is read. A policy with no account is an
    /// unchecked listener, and so is a group alone: both are refused here.
    fn peer_policy(&self) -> Result<tatarus_net::PeerCredPolicy> {
        let uid = self.spire_agent_uid.context(
            "identity.spire_agent_uid is required with workload_api_socket: it is the account \
             the SPIRE agent runs as, and the process takes its identity and trust bundle from \
             whatever listens on that socket (spire_agent_gid alone does not restrict it)",
        )?;
        Ok(tatarus_net::PeerCredPolicy {
            uid,
            gid: self.spire_agent_gid,
        })
    }
}

/// Where the process gets its workload identity: the SPIRE Workload API, or PEM files that a
/// sidecar rotates. A configuration that names members of both is refused.
#[derive(Deserialize)]
#[serde(untagged)]
enum IdentityFiles {
    Workload(WorkloadFiles),
    Pem(PemFiles),
}

impl IdentityFiles {
    fn validate(&self) -> Result<()> {
        match self {
            Self::Workload(files) => files.peer_policy().map(drop),
            Self::Pem(_) => Ok(()),
        }
    }

    /// The SPIFFE ID the replica will have, found without a network: the one the configuration
    /// expects of the Workload API, or the one in the certificate file.
    fn expected_id(&self) -> Result<SpiffeId> {
        match self {
            Self::Workload(files) => Ok(files.spiffe_id.clone()),
            Self::Pem(files) => Ok(files.load()?.current().spiffe_id().clone()),
        }
    }

    async fn load(&self) -> Result<Arc<IdentitySource>> {
        match self {
            Self::Workload(files) => {
                let policy = files.peer_policy()?;
                Ok(IdentitySource::from_workload_api_with_peer_policy(
                    files.workload_api_socket.clone(),
                    files.spiffe_id.clone(),
                    Arc::new(SystemClock),
                    WORKLOAD_BOOTSTRAP_TIMEOUT,
                    Some(policy),
                )
                .await
                .context("fetch the workload identity from the Workload API")?)
            }
            Self::Pem(files) => {
                let source = files.load()?;
                // The reloader holds a weak reference to the source and stops with it.
                drop(source.spawn_reloader(RELOAD_INTERVAL));
                Ok(source)
            }
        }
    }
}

/// The configuration file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    bind: SocketAddr,
    /// The name of the deployment whose log this replica holds. The access document must carry
    /// the same name.
    deployment: String,
    identity: IdentityFiles,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    /// The signed access document.
    access: PathBuf,
    /// The directory of the log's segments.
    log_dir: PathBuf,
    /// The directory of the version state.
    state_dir: PathBuf,
    /// Whether a client certificate must name a pod instance. True unless set to `false`.
    #[serde(default)]
    require_pod_uid: Option<bool>,
    /// ADR 0035 test-environment profile. Refused under hardware-custody
    /// trust roots; an evaluation-custody deployment can enable it, and
    /// its records are profile-marked and cannot merge into a production
    /// history.
    #[serde(default)]
    test_environment_evaluation_custody: bool,
}

/// What `check-config` found: the checks `serve` makes, and what it would run on.
#[derive(Debug)]
pub struct Checked {
    replica: SpiffeId,
    access_version: u64,
    access_digest: Sha256Digest,
}

impl Checked {
    /// The SPIFFE ID the replica would serve as.
    #[must_use]
    pub const fn replica(&self) -> &SpiffeId {
        &self.replica
    }

    /// The version of the access document that was checked.
    #[must_use]
    pub const fn access_version(&self) -> u64 {
        self.access_version
    }

    /// The digest of the access document's signed payload.
    #[must_use]
    pub const fn access_digest(&self) -> &Sha256Digest {
        &self.access_digest
    }
}

/// A replica that has verified its inputs, recorded the version of its access document, opened
/// its log and bound its listener.
pub struct Running {
    // Held for as long as the replica serves: it is the lock on the version state.
    reloader: AccessReloader,
    listener: TcpListener,
    tls: ServerTls,
    store: WalStore,
    opened: StoreOpenReport,
    replica: ReplicaConfig,
    access_version: u64,
}

/// Re-reads the signed access document and swaps it into the running replica.
#[derive(Clone)]
pub struct AccessReloader {
    access: PathBuf,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    deployment: String,
    replica: SpiffeId,
    versions: Arc<VersionGuard>,
    publication: Arc<RwLock<PublishedAccess>>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("replica", &self.replica.identity)
            .field("access_version", &self.access_version)
            .finish_non_exhaustive()
    }
}

impl Running {
    /// The address the listener is bound to.
    ///
    /// # Errors
    /// The socket's address cannot be read.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The SPIFFE ID the replica serves as.
    #[must_use]
    pub const fn replica(&self) -> &SpiffeId {
        &self.replica.identity
    }

    /// The version of the access document the replica applies.
    #[must_use]
    pub const fn access_version(&self) -> u64 {
        self.access_version
    }

    /// A handle that reloads the access document while this replica serves.
    #[must_use]
    pub fn access_reloader(&self) -> AccessReloader {
        self.reloader.clone()
    }

    /// What opening the log found.
    #[must_use]
    pub const fn opened(&self) -> &StoreOpenReport {
        &self.opened
    }

    /// Serves until `shutdown` resolves, then lets requests in flight finish.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> ShutdownReport {
        tatarus_wal::serve(
            self.listener,
            self.tls,
            self.store,
            self.opened,
            self.replica,
            shutdown,
        )
        .await
    }
}

fn read_bounded(path: &Path, what: &str, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    local_file::open_trusted_read(path)
        .with_context(|| format!("open the {what}"))?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read the {what}"))?;
    ensure!(
        u64::try_from(bytes.len())? <= max,
        "the {what} exceeds {max} bytes"
    );
    Ok(bytes)
}

impl AccessReloader {
    /// Verifies the access document again and swaps it in if it passes.
    ///
    /// A failure leaves the previous grants in place.
    ///
    /// # Errors
    /// The file is missing, the signature or version guard refuses it, the
    /// document is outside its validity window, or the publication lock is
    /// poisoned.
    pub fn reload(&self) -> Result<u64> {
        let now = SystemClock.now();
        let roots = TrustRoots::load(
            &read_bounded(&self.trust_roots, "trust roots", MAX_POLICY_FILE_BYTES)?,
            &self.trust_roots_sha256,
        )
        .context("load the pinned trust roots")?;
        let access = SignedAccess::load(
            &read_bounded(&self.access, "access document", MAX_POLICY_FILE_BYTES)?,
            &roots,
            now,
        )
        .context("verify the signed access document")?;
        // Keep durable acceptance and publication in order across reloads.
        let mut guard = self
            .publication
            .write()
            .map_err(|_| anyhow::anyhow!("the access publication lock is poisoned"))?;
        access.check_valid_at(SystemClock.now())?;
        let version = access.version();
        let next = PublishedAccess {
            version,
            digest: *access.digest(),
            not_before: access.not_before(),
            not_after: access.not_after(),
            grants: access
                .accept_for(&self.deployment, &self.replica, &self.versions)
                .context("the access document is not one this replica may run on")?,
        };
        *guard = next;
        Ok(version)
    }
}

/// The transport's limits for a replica: [`ReplicaConfig::default_limits`], with the time a
/// stopping replica waits for requests in flight brought down to just past one request.
fn limits() -> ServerLimits {
    let limits = ReplicaConfig::default_limits();
    ServerLimits {
        shutdown_grace: limits.request_timeout.saturating_add(SHUTDOWN_MARGIN),
        ..limits
    }
}

impl Config {
    /// Reads the configuration at `path`.
    ///
    /// # Errors
    /// The file is not a regular file owned by this account, is over 64 KiB, is not strict
    /// JSON within the parser's limits, or has a member this version does not know. The log
    /// and version state must be in separate directories.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, "configuration", MAX_CONFIG_BYTES)?;
        let config: Self = parse_as(
            &bytes,
            &Limits {
                max_bytes: usize::try_from(MAX_CONFIG_BYTES)?,
                ..Limits::DEFAULT
            },
        )
        .context("parse the configuration")?;
        config.identity.validate()?;
        // The log may be created on first start. For an existing log, compare the directories
        // themselves so that aliases such as state/../state cannot hide a shared directory.
        let same_directory = match std::fs::metadata(&config.log_dir) {
            Ok(log) => {
                let state = std::fs::metadata(&config.state_dir).context("inspect state_dir")?;
                (log.dev(), log.ino()) == (state.dev(), state.ino())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                config.log_dir == config.state_dir
            }
            Err(error) => return Err(error).context("inspect log_dir"),
        };
        ensure!(
            !same_directory,
            "log_dir and state_dir must be different directories: the log owns every file in its \
             directory"
        );
        Ok(config)
    }

    /// The trust roots, checked against their pinned digest, and the access document, checked
    /// against them.
    fn signed_inputs(&self, now: tatarus_core::UnixMillis) -> Result<(TrustRoots, SignedAccess)> {
        let roots = TrustRoots::load(
            &read_bounded(&self.trust_roots, "trust roots", MAX_POLICY_FILE_BYTES)?,
            &self.trust_roots_sha256,
        )
        .context("load the pinned trust roots")?;
        let access = SignedAccess::load(
            &read_bounded(&self.access, "access document", MAX_POLICY_FILE_BYTES)?,
            &roots,
            now,
        )
        .context("verify the signed access document")?;
        Ok((roots, access))
    }

    fn version_state(&self) -> PathBuf {
        self.state_dir.join(VERSION_STATE)
    }

    /// Everything `serve` checks before it opens a socket, with nothing recorded and nothing
    /// locked: what `check-config` runs.
    ///
    /// It reads the version state ([`VersionGuard::observe`]) and refuses an access document
    /// that [`Config::start`] would refuse, but it does not record the candidate's version. A
    /// pre-flight that recorded it would make a candidate that was never deployed the version
    /// every later start is held to, and one that took the guard's lock or the log's could not
    /// run beside the replica that is serving. It does not open the log.
    ///
    /// # Errors
    /// A file is missing or has the wrong owner or mode, the trust roots do not match their
    /// pinned digest, or the access document is not signed by a platform administrator, is for
    /// another deployment, is outside its validity window, does not name this replica,
    /// or is older than one it accepted.
    pub fn check(&self) -> Result<Checked> {
        let (roots, access) = self.signed_inputs(SystemClock.now())?;
        tatarus_wal::WalProfile::for_deployment(&roots, self.test_environment_evaluation_custody)?;
        let replica = self.identity.expected_id()?;
        let observed = VersionGuard::observe(&self.version_state())
            .context("read the durable version state")?;
        access.check_valid_at(SystemClock.now())?;
        access
            .check_for(&self.deployment, &replica, &observed)
            .context("the access document is not one this replica may run on")?;
        Ok(Checked {
            replica,
            access_version: access.version(),
            access_digest: *access.digest(),
        })
    }

    /// Verifies every input, opens the log, binds the listener and records the access
    /// document's version.
    ///
    /// The order is the order of what a start that fails may leave behind:
    ///
    /// 1. The signed inputs, the identity, and whether the document is one this replica may
    ///    run on, judged against the version state as it is read. Nothing is created, locked
    ///    or written. A document for another deployment, for other replicas, or older than one
    ///    accepted ends the start here.
    /// 2. The lock on the version state and the log, which takes the log's lock and may cut a
    ///    torn tail.
    /// 3. The listener.
    /// 4. The version, recorded last, by the decision that step 1 only previewed. A start
    ///    that fails because the log cannot be read or the address is taken has therefore not
    ///    made its document the version every later start is held to.
    ///
    /// The listener is bound and does not accept until [`Running::run`].
    ///
    /// # Errors
    /// As [`Config::check`], and: the workload identity cannot be loaded, the version state or
    /// the log is held by another process or cannot be read, or the address cannot be bound.
    pub async fn start(self) -> Result<Running> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let (roots, access) = self.signed_inputs(clock.now())?;
        let wal_profile = tatarus_wal::WalProfile::for_deployment(
            &roots,
            self.test_environment_evaluation_custody,
        )?;
        if wal_profile.is_test_environment() {
            tracing::warn!("WAL replica uses test-environment custody for approved annotations");
        }
        let identity = self.identity.load().await?;
        let replica = identity.current().spiffe_id().clone();
        let observed = VersionGuard::observe(&self.version_state())
            .context("read the durable version state")?;
        access.check_valid_at(clock.now())?;
        access
            .check_for(&self.deployment, &replica, &observed)
            .context("the access document is not one this replica may run on")?;

        let versions =
            VersionGuard::open(&self.version_state()).context("open the durable version state")?;
        let log_dir = self.log_dir.clone();
        let (store, opened) = tokio::task::spawn_blocking(move || {
            WalStore::open_for(&log_dir, default_log_options(), wal_profile)
        })
        .await
        .context("open the log")?
        .context("open the log")?;

        let tls = server_config(
            identity,
            ServerTlsPolicy {
                allowed_trust_domains: [roots.trust_domain().clone()].into(),
                require_pod_uid: self.require_pod_uid.unwrap_or(true),
            },
        )
        .context("configure mutual TLS")?;
        let listener = TcpListener::bind(self.bind)
            .await
            .context("bind the replica endpoint")?;

        // Under the guard's lock, so against the state as it is now and not as it was read.
        let access_version = access.version();
        let access_digest = *access.digest();
        let access_not_before = access.not_before();
        let access_not_after = access.not_after();
        let versions = Arc::new(versions);
        // Identity acquisition and opening the log can outlast the signed window.
        access.check_valid_at(clock.now())?;
        let grants = access
            .accept_for(&self.deployment, &replica, &versions)
            .context("the access document is not one this replica may run on")?;
        let publication = Arc::new(RwLock::new(PublishedAccess {
            grants: grants.clone(),
            version: access_version,
            digest: access_digest,
            not_before: access_not_before,
            not_after: access_not_after,
        }));
        let reloader = AccessReloader {
            access: self.access.clone(),
            trust_roots: self.trust_roots.clone(),
            trust_roots_sha256: self.trust_roots_sha256,
            deployment: self.deployment.clone(),
            replica: replica.clone(),
            versions,
            publication: Arc::clone(&publication),
        };
        Ok(Running {
            reloader,
            listener,
            tls,
            store,
            opened,
            replica: ReplicaConfig {
                identity: replica,
                access: grants,
                roots: Arc::new(roots),
                clock,
                limits: limits(),
                access_version,
                access_digest,
                access_not_before,
                access_not_after,
                publication: Some(publication),
            },
            access_version,
        })
    }
}
