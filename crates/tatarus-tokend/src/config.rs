//! The process's configuration, and everything built from it before the first request.
//!
//! # What is trusted, and from where
//!
//! Nothing in the configuration file is trusted to say who may do what. The file names where
//! things are and which digest the pinned trust roots must have; the things themselves are
//! checked on load:
//!
//! - **Trust roots**: the file must hash to `trust_roots_sha256`, which an operator pins out of
//!   band. Every signed input below is verified against them.
//! - **Entry catalog**: a signed file naming the agents, backends and forwarding gateways. The
//!   endpoint allowlists are derived from it, so the configuration cannot widen who may call
//!   which endpoint. A version lower than the highest this node accepted is refused, across
//!   restarts ([`VersionGuard`]).
//! - **Service identity**: the Token Service's own SPIFFE ID comes from its certificate and is
//!   not configured. The issuer key's access policy, the Receipt WAL node key and every
//!   statement it signs are checked against that one identity at start, so a misconfiguration
//!   fails at start and not on the first mint.
//! - **Key files**: read only when owned by the account and not writable by others
//!   ([`local_file::open_trusted_read`]), and held in zeroizing buffers. A secret key, the Receipt
//!   WAL node key, is also refused when group or other can read it
//!   ([`local_file::open_private_read`]).
//! - **The Workload API**: the process takes its identity, and the trust bundle it verifies every
//!   peer against, from whoever listens on the agent's socket. The kernel's record of that
//!   listener's account is the only check on it, so `spire_agent_uid` is required and a
//!   configuration without it is refused, not run unchecked.
//!
//! Every struct refuses unknown members: a misspelt setting is an error and not a default.

use std::io::Read;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

mod hardware;
pub use hardware::load_hardware_node_signer;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, KeyCustody, ResourceUri, Sha256Digest, SpiffeId, SystemClock};
use tatarus_crypto::{
    AccessPolicy, KeyManager, PublicKey, SignatureAlgorithm, SigningKey, SoftwareKeyStore,
    Zeroizing,
};
use tatarus_keymanager_pkcs11::{Pkcs11Config, Pkcs11KeyManager};
use tatarus_net::{
    Address, Client, IdentityPaths, IdentitySource, ServerLimits, ServerTls, ServerTlsPolicy,
    server_config,
};
use tatarus_registry::Registry;
use tatarus_revocation_api::DistributionClient;
use tatarus_revocation_state::{
    local_file,
    revocation::{JournalBudget, Replica},
};
use tatarus_token_service::{SignedEntryCatalog, TokenService};
use tatarus_trust::{NodeChain, Role, TrustRoots, VersionGuard};
use tatarus_wal::{
    MtlsTransport, NodeSigner, ReplicaSpec, Replication, StatementKind, WalAccess, WalClient,
    WalProfile,
};
use tokio::net::TcpListener;

use crate::admission::{AdmissionLimits, Allowance};
use crate::approval_desk::{ApprovalDeskFiles, ApprovalDeskServer, StagedApprovalDesk};
use crate::bindings::{POD_BINDINGS_DIR, PodBindingJournal};
use crate::feed::{IntentPump, RevocationFollower};
use crate::mintlog::WalMintLog;
use crate::replay::{Database, MemoryReplayStore};
use crate::revocation::ReplicaView;
use crate::server::{EndpointParts, SessionChecks, TokenEndpoint};

/// The largest configuration file. A file this large is not a configuration.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
/// The largest trust roots, catalog or node chain file.
const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
/// The largest key file: a PKCS#8 Ed25519 key is under 100 bytes, a raw public key is 32.
const MAX_KEY_FILE_BYTES: u64 = 4096;
/// The catalog and revocation stream checkpoints under `state_dir`.
const VERSION_STATE: &str = "token-service-versions.json";
const CATALOG_KIND: &str = "entry-catalog";
const RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const WORKLOAD_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);
/// The Token Service's own deadline for a request (`ADR 0015`: 250 ms), which the caller's
/// deadline cannot extend.
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 250;
/// The longest request deadline a configuration may set. A longer wait than this is a queue.
const MAX_REQUEST_TIMEOUT_MS: u64 = 2_000;
/// How far past the process's own request deadline the transport lets a handler run before it
/// drops it. The endpoint answers inside its deadline by itself; the transport's timeout is the
/// backstop for a wait it did not bound, and without this it would be the library's minute.
const TRANSPORT_MARGIN: Duration = Duration::from_secs(1);
const DEFAULT_FEED_POLL_MS: u64 = 500;
const MIN_FEED_POLL_MS: u64 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PemFiles {
    certificate_chain: PathBuf,
    private_key: PathBuf,
    trust_bundle: PathBuf,
}

impl From<PemFiles> for IdentityPaths {
    fn from(files: PemFiles) -> Self {
        Self {
            certificate_chain: files.certificate_chain,
            private_key: files.private_key,
            trust_bundle: files.trust_bundle,
        }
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
    /// every peer is verified against. Whatever listens on the socket can therefore make the
    /// process anyone, and make it believe anyone, so the account of the listener is checked
    /// against the kernel's record of it before a byte is read. A policy with no account is an
    /// unchecked listener, and so is a group alone: both are refused here, and the check cannot
    /// be left off by leaving a setting out.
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
    /// What the configuration must say before anything is opened.
    fn validate(&self) -> Result<()> {
        match self {
            Self::Workload(files) => files.peer_policy().map(drop),
            Self::Pem(_) => Ok(()),
        }
    }

    async fn load(self) -> Result<Arc<IdentitySource>> {
        let clock = Arc::new(SystemClock);
        match self {
            Self::Workload(files) => {
                let policy = files.peer_policy()?;
                Ok(IdentitySource::from_workload_api_with_peer_policy(
                    files.workload_api_socket,
                    files.spiffe_id,
                    clock,
                    WORKLOAD_BOOTSTRAP_TIMEOUT,
                    Some(policy),
                )
                .await?)
            }
            Self::Pem(files) => {
                let source = IdentitySource::from_files_pinned(files.into(), clock)?;
                // The reloader holds a weak reference to the source and stops with it.
                drop(source.spawn_reloader(RELOAD_INTERVAL));
                Ok(source)
            }
        }
    }
}

/// One peer service: where it is and the identity it must prove.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PeerFiles {
    host: String,
    port: u16,
    identity: SpiffeId,
}

impl PeerFiles {
    fn replica(&self) -> Result<ReplicaSpec> {
        Ok(ReplicaSpec {
            address: Address::new(&self.host, self.port).context("invalid peer address")?,
            identity: self.identity.clone(),
        })
    }
}

/// How mint records reach the Receipt WAL, and who signs them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalFiles {
    replicas: Vec<PeerFiles>,
    /// How many replicas must acknowledge. Required with more than one replica, and then a
    /// strict majority. With one replica it may be omitted or `1`: that is the standalone
    /// topology and the receipts say so.
    #[serde(default)]
    quorum: Option<usize>,
    /// Choose one source for the node's Ed25519 key. An explicit JSON
    /// null is never an instruction to fall back to the other source.
    #[serde(default, deserialize_with = "key_path")]
    node_key: Option<PathBuf>,
    #[serde(default, deserialize_with = "key_path")]
    node_pkcs11: Option<PathBuf>,
    /// The certificate chain that vouches for that key (`tatarus_trust::NodeChain`, JSON).
    node_chain: PathBuf,
    /// The append deadline in milliseconds. The specification's 15 ms when absent. It is at least
    /// 1, because a zero deadline fails every record, and at most `request_timeout_ms`, because
    /// a record is part of a request and the request does not wait past its own deadline for it.
    #[serde(default)]
    deadline_ms: Option<u64>,
}

fn key_path<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<PathBuf>, D::Error> {
    PathBuf::deserialize(input).map(Some)
}

/// The Revocation service this process follows.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationFiles {
    host: String,
    port: u16,
    /// The identity the Revocation service must prove.
    authority: SpiffeId,
    cluster: String,
    /// The 32-byte Ed25519 public key that signs entries.
    entry_key: PathBuf,
    /// The 32-byte Ed25519 public key that signs freshness heartbeats. It must differ from
    /// `entry_key`, which the replica enforces.
    freshness_key: PathBuf,
    /// Explicit retained history plan; omitted plans retain the 63,200-entry default.
    #[serde(default)]
    journal_budget: JournalBudget,
}

/// Which Receipt WAL records the Token Service may learn dispatch intents from.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedFiles {
    /// The selected member, checked even when every member is read.
    replica: PeerFiles,
    /// Read each configured writer destination. Existing deployments keep
    /// reading only the selected replica unless they opt in.
    #[serde(default)]
    all_replicas: bool,
    /// Who may write which statements, as the replica holds it. A feed with other grants than
    /// the replica's would attest what the replica refuses.
    grants: Vec<GrantFiles>,
    #[serde(default)]
    poll_ms: Option<u64>,
    /// Optional path to an owner-private (`0600`) cursor checkpoint file (`TD3`)
    /// so restarts skip expired/closed WAL history while retaining live intents.
    #[serde(default)]
    cursor_path: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFiles {
    workload: SpiffeId,
    kinds: Vec<StatementKind>,
}

/// PKCS#11 token settings. The PIN stays in `pin_file`; it is never a member
/// of this document.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pkcs11Files {
    module: PathBuf,
    token_label: String,
    pin_file: PathBuf,
    access: AccessPolicy,
}

impl Pkcs11Files {
    fn manager_config(&self) -> Pkcs11Config {
        Pkcs11Config {
            module: self.module.clone(),
            token_label: self.token_label.clone(),
            pin_file: self.pin_file.clone(),
            access: self.access.clone(),
        }
    }
}

/// One kind of caller's allowance, as the file writes it.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowanceFile {
    /// How many requests the caller may make at once.
    burst: u32,
    /// How many more it earns each minute.
    per_minute: u32,
}

/// How fast each kind of caller may ask for mints. A kind that is left out has the default
/// ([`AdmissionLimits::default`]); there is no way to write "no limit".
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionFiles {
    #[serde(default)]
    edge: Option<AllowanceFile>,
    #[serde(default)]
    agent: Option<AllowanceFile>,
    #[serde(default)]
    gateway: Option<AllowanceFile>,
}

impl AdmissionFiles {
    fn limits(self) -> Result<AdmissionLimits> {
        let defaults = AdmissionLimits::default();
        let one = |file: Option<AllowanceFile>, default: Allowance, name: &str| match file {
            None => Ok(default),
            Some(file) => Allowance::new(file.burst, file.per_minute)
                .with_context(|| format!("admission.{name} is not an allowance")),
        };
        Ok(AdmissionLimits {
            edge: one(self.edge, defaults.edge, "edge")?,
            agent: one(self.agent, defaults.agent, "agent")?,
            gateway: one(self.gateway, defaults.gateway, "gateway")?,
        })
    }
}

/// Whether, and how, a proof nonce is remembered.
#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum ReplayMode {
    /// No store. A gateway-forwarded exchange that carries the agent's proof is refused, which
    /// leaves high-assurance routes unserved. The default until an authority is configured.
    #[default]
    None,
    /// An in-memory store. A nonce is single-use on this process only. Two replicas would each
    /// accept the same proof once, and a restart forgets every nonce, so this is for a single
    /// replica and is chosen on purpose. The shared store is `tatarus-postgres-replay`.
    SingleReplicaMemory,
    /// A shared PostgreSQL 17+ writer authenticated using direct mutual TLS.
    Postgres(Database),
}

/// The process's configuration.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    bind: SocketAddr,
    identity: IdentityFiles,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    /// The issuer URI that the delegation tokens carry.
    issuer: ResourceUri,
    entry_catalog: PathBuf,
    /// How many distinct reviewers must have signed the catalog. The floor in the library
    /// applies when this is lower.
    entry_catalog_reviewers: usize,
    /// The software key store directory (evaluation custody). Required unless
    /// `pkcs11` is set. The two cannot both be set.
    #[serde(default)]
    key_store: Option<PathBuf>,
    /// A PKCS#11 token that holds the root keys and derivation masters.
    /// Required unless `key_store` is set.
    #[serde(default)]
    pkcs11: Option<Pkcs11Files>,
    /// A directory only this process writes, for the version guard.
    state_dir: PathBuf,
    #[serde(default)]
    replay: ReplayMode,
    receipt_wal: WalFiles,
    revocation: RevocationFiles,
    #[serde(default)]
    intent_feed: Option<FeedFiles>,
    #[serde(default)]
    request_timeout_ms: Option<u64>,
    /// How fast each kind of caller may ask for mints.
    #[serde(default)]
    admission: AdmissionFiles,
    /// ADR 0035 test-environment profile only. Production refuses this.
    #[serde(default)]
    test_environment_evaluation_custody: bool,
    /// RC-3 issuer controls for a disposable deployment under evaluation roots.
    #[serde(default)]
    test_environment_delegation_check: bool,
    /// Opt-in Token Service–hosted Approval Desk (`APR-007`). When absent, the
    /// process serves only the token endpoints and opens no desk listener.
    #[serde(default)]
    approval_desk: Option<ApprovalDeskFiles>,
}

/// What `check-config` found: the checks `serve` makes, and what it would run on.
#[derive(Debug)]
pub struct Checked {
    catalog_version: u64,
    node_subject: SpiffeId,
}

impl Checked {
    /// The version of the entry catalog that was checked.
    #[must_use]
    pub const fn catalog_version(&self) -> u64 {
        self.catalog_version
    }

    /// The identity the Receipt WAL node key is certified for.
    #[must_use]
    pub const fn node_subject(&self) -> &SpiffeId {
        &self.node_subject
    }
}

/// The inputs checked before `serve` starts its endpoints. This holds the lock on
/// the version state, so a process that has one has recorded the catalog it will run on.
pub struct Verified {
    roots: Arc<TrustRoots>,
    catalog: SignedEntryCatalog,
    keys: Arc<dyn KeyManager>,
    node: NodeSigner,
    replica: Replica,
    approval_desk: Option<Box<StagedApprovalDesk>>,
}

impl std::fmt::Debug for Verified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verified")
            .field("catalog_version", &self.catalog.version())
            .field("node", self.node.subject())
            .finish_non_exhaustive()
    }
}

impl Verified {
    /// The version of the catalog the process will serve.
    #[must_use]
    pub fn catalog_version(&self) -> u64 {
        self.catalog.version()
    }

    /// The identity the Receipt WAL node key is certified for.
    #[must_use]
    pub fn node_subject(&self) -> &SpiffeId {
        self.node.subject()
    }
}

// Only the trusted embedding host can select the pilot. A daemon config
// cannot request an in-process ticket recipient or switch a live endpoint.
enum Startup {
    Daemon(Option<SessionChecks>),
    ApprovalPilot(Box<Registry>),
}

/// The running pieces of the process.
pub struct Running {
    listener: TcpListener,
    tls: ServerTls,
    limits: ServerLimits,
    endpoint: Arc<TokenEndpoint>,
    follower: RevocationFollower,
    pumps: Vec<IntentPump>,
    approval_desk: Option<ApprovalDeskServer>,
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running").finish_non_exhaustive()
    }
}

impl Running {
    /// The address the endpoint listens on.
    ///
    /// # Errors
    /// The listener's own error.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The address the hosted Approval Desk listens on, when `approval_desk` is configured.
    ///
    /// # Errors
    /// The listener's own error.
    pub fn approval_desk_addr(&self) -> std::io::Result<Option<SocketAddr>> {
        self.approval_desk
            .as_ref()
            .map(ApprovalDeskServer::local_addr)
            .transpose()
    }

    /// Serves until `shutdown` resolves, and runs the revocation follower, the intent pumps,
    /// the replacement of the working key and any hosted Approval Desk beside it. The tasks
    /// stop with it.
    pub async fn run(self, shutdown: impl std::future::Future<Output = ()>) {
        // Dropping this future must also stop the workers holding the endpoint,
        // its signing keys and the durable version guard.
        let mut workers = tokio::task::JoinSet::new();
        workers.spawn(self.follower.run());
        workers.spawn(crate::server::rotate_working_keys(self.endpoint.clone()));
        for pump in self.pumps {
            workers.spawn(pump.run());
        }
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let desk = async move {
            if let Some(desk) = self.approval_desk {
                let report = desk
                    .run(async move {
                        // Closing the channel (e.g. session worker failure)
                        // is also a request to stop taking approvals.
                        drop(stop_rx.wait_for(|stopped| *stopped).await);
                    })
                    .await;
                tracing::info!(?report, "approval desk stopped");
            }
        };
        let token = crate::server::serve(
            self.listener,
            self.tls,
            self.limits,
            self.endpoint,
            async move {
                shutdown.await;
                stop_tx.send_replace(true);
            },
        );
        let (report, ()) = tokio::join!(Box::pin(token), Box::pin(desk));
        tracing::info!(?report, "token service stopped");
        workers.shutdown().await;
    }
}

impl Config {
    /// Check listener assignments against the deployment's independent network policy.
    /// An absent Desk port requires that the Desk is disabled.
    ///
    /// # Errors
    /// The configured listeners differ from the deployment's expected ports.
    pub fn check_listener_ports(&self, token: NonZeroU16, desk: Option<NonZeroU16>) -> Result<()> {
        ensure!(
            self.bind.port() == token.get(),
            "configured token listener does not match --expected-token-port"
        );
        ensure!(
            self.approval_desk.as_ref().map(ApprovalDeskFiles::port) == desk.map(NonZeroU16::get),
            "configured approval_desk listener does not match --expected-desk-port"
        );
        Ok(())
    }

    /// Reads the configuration at `path`.
    ///
    /// # Errors
    /// The file is not a regular file owned by this account, is over 64 KiB, is not canonical
    /// JSON within the parser's limits, or has a member this version does not know.
    pub fn load(path: &Path) -> Result<Self> {
        let mut bytes = Vec::new();
        local_file::open_trusted_read(path)
            .context("open the configuration")?
            .take(MAX_CONFIG_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .context("read the configuration")?;
        ensure!(
            u64::try_from(bytes.len())? <= MAX_CONFIG_BYTES,
            "the configuration exceeds 64 KiB"
        );
        let config: Self = parse_as(
            &bytes,
            &Limits {
                max_bytes: usize::try_from(MAX_CONFIG_BYTES)?,
                ..Limits::DEFAULT
            },
        )
        .context("parse the configuration")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        self.revocation.journal_budget.validate()?;
        let timeout = self
            .request_timeout_ms
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS);
        ensure!(
            (1..=MAX_REQUEST_TIMEOUT_MS).contains(&timeout),
            "request_timeout_ms must be between 1 and {MAX_REQUEST_TIMEOUT_MS}"
        );
        self.identity.validate()?;
        self.admission.limits()?;
        let replay_db = match &self.replay {
            ReplayMode::Postgres(db) => {
                db.validate()?;
                Some(db)
            }
            ReplayMode::None | ReplayMode::SingleReplicaMemory => None,
        };
        ensure!(
            !self.receipt_wal.replicas.is_empty(),
            "receipt_wal needs at least one replica"
        );
        // Validate the fan-out bound, distinct addresses and identities, and
        // the strict write majority before opening keys or recording versions.
        self.receipt_wal.replication()?;
        ensure!(
            self.receipt_wal.node_key.is_some() != self.receipt_wal.node_pkcs11.is_some(),
            "receipt_wal requires exactly one of node_key and node_pkcs11"
        );
        if let Some(deadline) = self.receipt_wal.deadline_ms {
            ensure!(
                (1..=timeout).contains(&deadline),
                "receipt_wal.deadline_ms must be between 1 and request_timeout_ms ({timeout}): a \
                 zero deadline fails every mint, and a request does not wait for a record past \
                 its own deadline"
            );
        }
        if let Some(feed) = &self.intent_feed {
            feed.targets(&self.receipt_wal)?;
            ensure!(
                feed.poll_ms.unwrap_or(DEFAULT_FEED_POLL_MS) >= MIN_FEED_POLL_MS,
                "intent_feed.poll_ms must be at least {MIN_FEED_POLL_MS}"
            );
        }
        if let Some(desk) = &self.approval_desk {
            desk.validate(self.bind, replay_db)?;
            ensure!(
                !matches!(self.replay, ReplayMode::None),
                "approval_desk requires an explicit replay store (replay.postgres or single_replica_memory)"
            );
            self.intent_feed
                .as_ref()
                .context("approval_desk requires intent_feed")?;
        }
        match (&self.key_store, &self.pkcs11) {
            (Some(_), None) | (None, Some(_)) => {}
            (Some(_), Some(_)) => {
                bail!("key_store and pkcs11 cannot both be set; a process has one key manager")
            }
            (None, None) => bail!("set key_store or pkcs11; a process has one key manager"),
        }
        Ok(())
    }

    /// Opens the configured key manager. Software custody and PKCS#11 are
    /// mutually exclusive; [`Self::validate`] already refused every other pair.
    fn open_keys(&self) -> Result<Arc<dyn KeyManager>> {
        match (&self.key_store, &self.pkcs11) {
            (Some(path), None) => Ok(Arc::new(
                SoftwareKeyStore::open(path).context("open the key store")?,
            )),
            (None, Some(pkcs11)) => Ok(Arc::new(
                Pkcs11KeyManager::open(&pkcs11.manager_config())
                    .context("open the PKCS#11 key manager")?,
            )),
            _ => bail!("set key_store or pkcs11; a process has one key manager"),
        }
    }

    /// The trust roots, checked against their pinned digest, and the entry catalog, checked
    /// against them: the part of every start-up check that reads the signed inputs.
    fn signed_inputs(
        &self,
        now: tatarus_core::UnixMillis,
        embedded_pilot: bool,
    ) -> Result<(TrustRoots, SignedEntryCatalog)> {
        // Embedders can deserialize Config directly instead of calling load.
        self.validate()?;
        // Refuse an embedded-only profile before opening keys or recording versions.
        ensure!(
            !self.test_environment_evaluation_custody || embedded_pilot,
            "test-environment evaluation custody requires the embedded approval pilot"
        );
        let roots = TrustRoots::load(
            &read_policy_file(&self.trust_roots, "trust roots")?,
            &self.trust_roots_sha256,
        )
        .context("load the pinned trust roots")?;
        ensure!(
            !self.test_environment_delegation_check || roots.custody() == KeyCustody::Evaluation,
            "test-environment delegation check requires evaluation custody"
        );
        WalProfile::for_deployment(&roots, self.test_environment_evaluation_custody)?;
        self.require_production_intent_readers(&roots)?;
        let catalog = SignedEntryCatalog::load_from_bytes(
            &read_policy_file(&self.entry_catalog, "entry catalog")?,
            &roots,
            self.entry_catalog_reviewers,
            now,
        )
        .context("verify the signed entry catalog")?;
        ensure!(
            matches!(self.replay, ReplayMode::Postgres(_))
                || !catalog
                    .backends()
                    .any(|backend| !backend.cumulative_limits.is_empty()),
            "signed cumulative limits require replay.postgres"
        );
        ensure!(
            !matches!(self.replay, ReplayMode::None) || catalog.federation().is_empty(),
            "signed federation routes require a replay store (replay.postgres or single_replica_memory)"
        );
        Ok((roots, catalog))
    }

    fn check_versions(
        &self,
        roots: &TrustRoots,
        catalog: &SignedEntryCatalog,
    ) -> Result<tatarus_trust::ObservedVersions> {
        let observed = VersionGuard::observe(&self.state_dir.join(VERSION_STATE))
            .context("read the durable version state")?;
        Replica::check_stream_with_budget(
            &self.revocation.cluster,
            &observed,
            self.revocation.journal_budget,
        )?;
        observed
            .would_accept(
                CATALOG_KIND,
                roots.trust_domain().as_str(),
                catalog.version(),
                catalog.digest(),
            )
            .context(
                "the entry catalog is older than one this node accepted, or conflicts with it",
            )?;
        Ok(observed)
    }

    fn check_approval_desk_feed(
        &self,
        roots: &TrustRoots,
        catalog: &SignedEntryCatalog,
    ) -> Result<()> {
        ensure!(
            !catalog.forwarding_gateways().is_empty(),
            "approval_desk needs a forwarding gateway in the signed catalog"
        );
        let feed = self
            .intent_feed
            .as_ref()
            .context("approval_desk requires intent_feed")?;
        ensure!(
            feed.grants.iter().any(|grant| {
                grant.kinds.contains(&StatementKind::DispatchIntent)
                    && grant.workload.trust_domain() == roots.trust_domain().as_str()
            }),
            "approval_desk needs a dispatch_intent writer in the trust domain"
        );
        Ok(())
    }

    /// Runs the `check-config` preflight. Opening a PKCS#11 key manager logs in to the
    /// configured token and signs one test message with each of its six root keys.
    /// The vendor module may contact a remote device and record these operations.
    ///
    /// It reads the version state ([`VersionGuard::observe`]) and refuses a catalog that
    /// [`Config::verify`] would refuse for being older than the node has accepted, but it does
    /// not record the candidate's version. A pre-flight that recorded it would make a
    /// candidate that was never deployed the version every later start is held to, and one
    /// that took the guard's lock could not run beside the node that is serving.
    ///
    /// # Errors
    /// The same as [`Config::verify`].
    pub fn check(&self) -> Result<Checked> {
        let now = SystemClock.now();
        let (roots, catalog) = self.signed_inputs(now, false)?;
        let observed = self.check_versions(&roots, &catalog)?;
        Replica::with_checkpoint_and_budget(
            &self.revocation.cluster,
            read_public_key(&self.revocation.entry_key)?,
            read_public_key(&self.revocation.freshness_key)?,
            None,
            self.revocation.journal_budget,
        )?;
        self.open_keys()?;
        let node = self.node_signer(&roots, now)?;
        if let Some(desk) = &self.approval_desk {
            self.check_approval_desk_feed(&roots, &catalog)?;
            desk.check_preflight(&roots, &observed, node.subject(), now)?;
        }
        Ok(Checked {
            catalog_version: catalog.version(),
            node_subject: node.subject().clone(),
        })
    }

    /// Loads the signed inputs, key manager and node chain, and records the catalog's version
    /// so that no older one is accepted after it.
    ///
    /// # Errors
    /// A file is missing or has the wrong owner or mode, the trust roots do not match their
    /// pinned digest, the catalog is not signed by enough reviewers or is older than one this
    /// node accepted, the key store does not open, or the node key is not the one the node
    /// chain certifies.
    pub fn verify(&self) -> Result<Verified> {
        self.verify_for_start(None)
    }

    fn verify_for_start(&self, pilot: Option<&Registry>) -> Result<Verified> {
        let now = SystemClock.now();
        let (roots, catalog) = self.signed_inputs(now, pilot.is_some())?;
        // Reject mismatched inputs before advancing the durable version state.
        if let Some(registry) = pilot {
            ensure!(
                self.approval_desk.is_none(),
                "approval pilot cannot be combined with approval_desk"
            );
            ensure!(
                registry.trust_domain() == roots.trust_domain()
                    && registry.signers().iter().all(|signed| {
                        roots
                            .signer_by_key(&signed.key_id, now)
                            .is_some_and(|signer| {
                                signer.subject == signed.subject
                                    && signer.has_role(Role::RegistryReviewer)
                            })
                    }),
                "approval pilot Registry reviewers must be trusted by the Token Service"
            );
            ensure!(
                registry.has_active_approver(),
                "approval pilot Registry has no active approver"
            );
            let feed = self
                .intent_feed
                .as_ref()
                .context("approval pilot requires intent_feed")?;
            // The processor signs WAL intents with its node identity. The
            // forwarding client presents its separate sender certificate.
            ensure!(
                feed.grants.iter().any(|grant| {
                    grant.kinds.contains(&StatementKind::DispatchIntent)
                        && grant.workload.trust_domain() == roots.trust_domain().as_str()
                }),
                "approval pilot needs a dispatch_intent writer in the trust domain"
            );
            ensure!(
                !catalog.forwarding_gateways().is_empty(),
                "approval pilot needs a forwarding gateway in the signed catalog"
            );
        } else if self.approval_desk.is_some() {
            self.check_approval_desk_feed(&roots, &catalog)?;
        }
        let versions = VersionGuard::open(&self.state_dir.join(VERSION_STATE))
            .context("open the durable version state")?;
        // Check both records under the guard's lock before either can advance.
        // An older deployment may have a catalog but no stream binding yet.
        let _ = self.check_versions(&roots, &catalog)?;
        let keys = self.open_keys()?;
        let node = self.node_signer(&roots, now)?;
        let approval_desk = match &self.approval_desk {
            Some(desk) => Some(Box::new(desk.stage(
                &roots,
                &versions,
                node.subject(),
                now,
            )?)),
            None => None,
        };
        let versions = Arc::new(versions);
        let replica = Replica::retained_with_budget(
            &self.revocation.cluster,
            read_public_key(&self.revocation.entry_key)?,
            read_public_key(&self.revocation.freshness_key)?,
            Arc::clone(&versions),
            self.revocation.journal_budget,
        )
        .context("start the revocation replica")?;
        versions
            .accept(
                CATALOG_KIND,
                roots.trust_domain().as_str(),
                catalog.version(),
                catalog.digest(),
            )
            .context(
                "the entry catalog is older than one this node accepted, or conflicts with it",
            )?;
        if let Some(staged) = &approval_desk {
            staged
                .token_registry
                .commit(&versions)
                .context("record the approval desk Registry version")?;
        }
        Ok(Verified {
            roots: Arc::new(roots),
            catalog,
            keys,
            node,
            replica,
            approval_desk,
        })
    }

    fn node_signer(&self, roots: &TrustRoots, now: tatarus_core::UnixMillis) -> Result<NodeSigner> {
        let wal = &self.receipt_wal;
        if let Some(config) = &wal.node_pkcs11 {
            return load_hardware_node_signer(config, &wal.node_chain, roots, now)
                .map(|(node, _)| node);
        }
        let path = wal
            .node_key
            .as_deref()
            .context("missing receipt_wal node key")?;
        let key = read_secret_file(path, "node key")?;
        let signer = SigningKey::from_pkcs8(SignatureAlgorithm::Ed25519, &key)
            .context("the node key is not a PKCS#8 Ed25519 key")?;
        let chain: NodeChain = parse_as(
            &read_policy_file(&wal.node_chain, "node chain")?,
            &Limits {
                max_bytes: usize::try_from(MAX_POLICY_FILE_BYTES)?,
                ..Limits::DEFAULT
            },
        )
        .context("parse the node chain")?;
        NodeSigner::new(Arc::new(signer), KeyCustody::Evaluation, chain, roots, now)
            .context("the node chain does not certify the node key under the pinned roots")
    }

    /// Opens the network side and returns the pieces ready to run.
    ///
    /// # Errors
    /// Anything in [`Config::verify`], the identity cannot be loaded, the node key or issuer
    /// key is not for this service's identity, or a socket cannot be bound.
    pub async fn start(self) -> Result<Running> {
        Box::pin(self.start_inner(Startup::Daemon(None))).await
    }

    /// Starts with the host's trusted session adapters and policies. User roots
    /// require a session and [`Running::run`] supervises its checks.
    ///
    /// # Errors
    /// The same errors as [`Self::start`].
    pub async fn start_with_session_checks(self, checks: SessionChecks) -> Result<Running> {
        Box::pin(self.start_inner(Startup::Daemon(Some(checks)))).await
    }

    /// Whether the embedded pilot requires the processor's test-only custody opt-in.
    #[must_use]
    pub const fn test_environment_evaluation_custody(&self) -> bool {
        self.test_environment_evaluation_custody
    }

    /// Require the embedded Token Service to use the processor's issuer
    /// and exact trust-root bytes. This check reads no files and takes no
    /// version lock. Startup still verifies the pinned file and its signers.
    ///
    /// # Errors
    /// Returns an error when either configured authority differs from the
    /// processor's independently pinned value.
    pub fn check_approval_authorities(
        &self,
        issuer: &ResourceUri,
        roots: Sha256Digest,
    ) -> Result<()> {
        ensure!(
            &self.issuer == issuer,
            "approval pilot issuer does not match the processor"
        );
        ensure!(
            self.trust_roots_sha256 == roots,
            "approval pilot trust roots do not match the processor"
        );
        Ok(())
    }

    /// Start the opt-in, single-process approval pilot. The trusted processor
    /// host supplies its verified Registry and the exact loopback address it
    /// will use for exchanges. Only this API returns a ticket recipient, and
    /// it is the same endpoint that [`Running::run`] serves over mutual TLS.
    ///
    /// Keep one instance. With `single_replica_memory`, stop admitting calls
    /// and drain outstanding proofs before restarting. The usual PostgreSQL
    /// verification and signed cumulative-limit requirements still apply.
    ///
    /// # Errors
    /// Rejects an absent replay store, a missing or unrelated intent feed,
    /// a non-loopback, zero-port or mismatched bind, an incompatible Registry
    /// or any ordinary startup error. Never falls back to daemon mode.
    pub async fn start_approval_pilot(
        self,
        expected_bind: SocketAddr,
        registry: Registry,
    ) -> Result<(Running, Arc<TokenEndpoint>)> {
        self.validate()?;
        ensure!(
            self.approval_desk.is_none(),
            "approval pilot cannot be combined with approval_desk"
        );
        ensure!(
            self.bind == expected_bind && self.bind.ip().is_loopback() && self.bind.port() != 0,
            "approval pilot requires the exact configured loopback bind with a nonzero port"
        );
        ensure!(
            !matches!(self.replay, ReplayMode::None),
            "approval pilot requires an explicit replay store"
        );
        self.intent_feed
            .as_ref()
            .context("approval pilot requires intent_feed")?;
        let running =
            Box::pin(self.start_inner(Startup::ApprovalPilot(Box::new(registry)))).await?;
        let endpoint = Arc::clone(&running.endpoint);
        Ok((running, endpoint))
    }

    async fn start_inner(self, startup: Startup) -> Result<Running> {
        let (checks, registry) = match startup {
            Startup::Daemon(checks) => (checks, None),
            Startup::ApprovalPilot(registry) => (None, Some(registry)),
        };
        let verified = self.verify_for_start(registry.as_deref())?;
        let identity = self.identity.load().await?;
        let workload = identity.current();
        let own = workload.spiffe_id().clone();
        ensure!(
            verified.node.subject() == &own,
            "the node key is certified for another workload than this service's identity"
        );
        if let Some(pod) = verified.node.writer().pod_uid() {
            ensure!(
                workload.pod_uid() == Some(pod),
                "the node key is certified for another Pod"
            );
        }
        drop(workload);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let keys = Arc::clone(&verified.keys);
        let (desk_registry, prepared_desk) = match verified.approval_desk {
            Some(staged) => {
                let (reg, prepared) = (*staged).into_parts();
                (Some(reg), Some(prepared))
            }
            None => (None, None),
        };

        let issuer_algorithm = SignatureAlgorithm::Es256;
        let mut service = TokenService::new(
            own,
            self.issuer.clone(),
            issuer_algorithm,
            keys.as_ref(),
            verified.catalog,
            clock.now(),
        )
        .context(
            "start the token service: the key store may not assign the issuer key to this identity",
        )?;
        if self.test_environment_delegation_check {
            service = service
                .with_test_environment_delegation_check(&verified.roots, |report| {
                    use std::io::Write;
                    let _logged =
                        writeln!(std::io::stderr().lock(), "TATARUS_ISSUANCE_V1 {report}");
                })
                .context("test-environment delegation check requires evaluation custody")?;
        }
        if let Some(registry) = registry {
            service.set_approver_registry(*registry);
        } else if let Some(registry) = desk_registry {
            service.set_approver_registry(registry);
        }
        // Before anything is served: a pod that held one tree's or one user's state before
        // the restart is still held for it. A journal that cannot be read stops the start.
        let (bindings, restored) =
            PodBindingJournal::open(&self.state_dir.join(POD_BINDINGS_DIR), &mut service).context(
                "open the pod binding journal under state_dir; do not delete it to get past \
                 this, an empty journal is every pod unbound",
            )?;
        tracing::info!(records = restored, "pod bindings restored");

        let wal_profile =
            WalProfile::for_deployment(&verified.roots, self.test_environment_evaluation_custody)?;
        let node = Arc::new(verified.node.with_profile(wal_profile));
        let client = Client::new(identity.clone());
        let transport = Arc::new(MtlsTransport::new(client.clone()));
        let wal = self.receipt_wal.client(transport.clone())?;
        let log = Arc::new(WalMintLog::new(node, wal, clock.clone()));

        // The replica keeps the version lock through the lifetime of the endpoint.
        let view = Arc::new(ReplicaView::new(verified.replica));
        let follower = RevocationFollower::new(
            DistributionClient::new(
                client,
                Address::new(&self.revocation.host, self.revocation.port)
                    .context("invalid revocation authority address")?,
                self.revocation.authority.clone(),
            ),
            view.clone(),
        );

        let tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: [verified.roots.trust_domain().clone()].into(),
                require_pod_uid: true,
            },
        )
        .context("configure mutual TLS")?;
        // Check the writer identity, privileges and synchronous replication
        // before opening a listener. There is no fallback to process memory.
        let (replay, writer) = match self.replay {
            ReplayMode::None => (None, None),
            ReplayMode::SingleReplicaMemory => {
                (Some(Arc::new(MemoryReplayStore::new(clock.clone()))), None)
            }
            ReplayMode::Postgres(db) => (
                None,
                Some(
                    db.open(
                        identity.clone(),
                        crate::replay::Requirements {
                            federation: service.has_federation_routes(),
                            cumulative: service
                                .catalog()
                                .backends()
                                .any(|backend| !backend.cumulative_limits.is_empty()),
                        },
                    )
                    .await
                    .context("connect to PostgreSQL proof writer")?,
                ),
            ),
        };
        let listener = TcpListener::bind(self.bind)
            .await
            .context("bind the token endpoint")?;

        let timeout = Duration::from_millis(
            self.request_timeout_ms
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
        );
        let parts = EndpointParts {
            service,
            roots: verified.roots.clone(),
            revocation: view,
            log,
            key_manager: keys,
            clock: clock.clone(),
            identity: identity.clone(),
            replay,
            request_timeout: timeout,
            admission: self.admission.limits()?,
            bindings,
        };
        let endpoint = match checks {
            Some(checks) => TokenEndpoint::new_with_session_checks(parts, checks),
            None => TokenEndpoint::new(parts),
        }
        .with_require_gateway_intent(self.intent_feed.is_some());
        let endpoint = Arc::new(match writer {
            Some(writer) => endpoint.with_writer(writer),
            None => endpoint,
        });
        let approval_desk = match prepared_desk {
            None => None,
            Some(prepared) => Some(
                Box::pin(prepared.bind_and_wire(
                    &verified.roots,
                    identity,
                    clock.clone(),
                    endpoint.clone(),
                    listener.local_addr()?,
                ))
                .await?,
            ),
        };
        let pumps = match &self.intent_feed {
            None => Vec::new(),
            Some(feed) => feed.pumps(
                &self.receipt_wal,
                &verified.roots,
                &transport,
                &endpoint,
                &clock,
                wal_profile,
            )?,
        };
        Ok(Running {
            listener,
            tls,
            limits: transport_limits(timeout),
            endpoint,
            follower,
            pumps,
            approval_desk,
        })
    }
}

/// The transport's limits for a process whose requests have `request_timeout`: the library's
/// defaults, with the time a handler may run brought from a minute to just past the process's
/// own deadline.
fn transport_limits(request_timeout: Duration) -> ServerLimits {
    ServerLimits {
        request_timeout: request_timeout.saturating_add(TRANSPORT_MARGIN),
        ..ServerLimits::default()
    }
}

impl WalFiles {
    /// How a record is replicated, as the configuration says: the standalone single replica, or
    /// a strict majority of several. A quorum that is not a strict majority, or none given for
    /// several replicas, is an error and not a default.
    fn replication(&self) -> Result<Replication> {
        let replicas = self
            .replicas
            .iter()
            .map(PeerFiles::replica)
            .collect::<Result<Vec<_>>>()?;
        match (replicas.as_slice(), self.quorum) {
            ([only], None | Some(1)) => Ok(Replication::single(only.clone())),
            ([_], Some(_)) => bail!("one replica has a quorum of one"),
            (_, Some(quorum)) => Replication::quorum(replicas, quorum)
                .context("the receipt WAL replicas and quorum are not a valid quorum"),
            (_, None) => bail!("receipt_wal.quorum is required with more than one replica"),
        }
    }

    fn client(&self, transport: Arc<MtlsTransport>) -> Result<WalClient> {
        let replication = self.replication()?;
        Ok(match self.deadline_ms {
            None => WalClient::new(replication, transport),
            Some(ms) => WalClient::with_deadline(replication, transport, Duration::from_millis(ms)),
        })
    }
}

impl Config {
    /// Hardware custody with more than one Receipt WAL replica must read every
    /// member. Evaluation custody, including the test-environment profile, may
    /// keep the older single-reader selector.
    fn require_production_intent_readers(&self, roots: &TrustRoots) -> Result<()> {
        let Some(feed) = &self.intent_feed else {
            return Ok(());
        };
        if roots.custody() == KeyCustody::Hardware
            && self.receipt_wal.replicas.len() > 1
            && !feed.all_replicas
        {
            bail!(
                "hardware-custody deployments with several Receipt WAL replicas must set intent_feed.all_replicas"
            );
        }
        Ok(())
    }
}

impl FeedFiles {
    /// No extra destinations. Each selected address must prove that exact
    /// WAL member's identity on every read.
    fn targets<'a>(&self, wal: &'a WalFiles) -> Result<&'a [PeerFiles]> {
        let selected = wal
            .replicas
            .iter()
            .find(|peer| **peer == self.replica)
            .context("intent_feed must read a configured Receipt WAL replica")?;
        Ok(if self.all_replicas {
            &wal.replicas
        } else {
            std::slice::from_ref(selected)
        })
    }

    fn grants(&self) -> WalAccess {
        let mut grants = WalAccess::new();
        for grant in &self.grants {
            grants = grants.allow_writer(grant.workload.clone(), grant.kinds.iter().copied());
        }
        grants
    }

    fn pumps(
        &self,
        wal: &WalFiles,
        roots: &TrustRoots,
        transport: &Arc<MtlsTransport>,
        endpoint: &Arc<TokenEndpoint>,
        clock: &Arc<dyn Clock>,
        profile: WalProfile,
    ) -> Result<Vec<IntentPump>> {
        let poll = Duration::from_millis(self.poll_ms.unwrap_or(DEFAULT_FEED_POLL_MS));
        let cursor_store = self
            .cursor_path
            .as_ref()
            .map(|path| {
                crate::cursor::IntentCursorStore::open(path)
                    .map(Arc::new)
                    .context("open intent_feed.cursor_path")
            })
            .transpose()?;
        // The mTLS peer, the read quorum and the write membership all
        // come from the same validated configuration.
        let replication = wal.replication()?;
        self.targets(wal)?
            .iter()
            .map(|target| {
                let peer = target.replica()?;
                let saved_cursor = cursor_store
                    .as_ref()
                    .map_or(0, |store| store.cursor_for(&peer.identity));
                let feed = match &replication {
                    Replication::Quorum(members) if self.all_replicas => {
                        tatarus_token_service::IntentFeed::for_quorum_member(
                            roots.clone(),
                            self.grants(),
                            members,
                            &peer,
                        )
                        .context("intent reader missing from WAL membership")?
                    }
                    Replication::Single(_) | Replication::Quorum(_) => {
                        tatarus_token_service::IntentFeed::new(roots.clone(), self.grants())
                    }
                }
                .with_profile(profile)
                .starting_after(saved_cursor);
                let mut pump = IntentPump::new(
                    transport.clone(),
                    peer,
                    feed,
                    endpoint.clone(),
                    clock.clone(),
                    poll,
                );
                if let Some(store) = &cursor_store {
                    pump = pump.with_cursor_store(Arc::clone(store));
                }
                Ok(pump)
            })
            .collect()
    }
}

fn read_policy_file(path: &Path, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    local_file::open_trusted_read(path)
        .with_context(|| format!("open the {what}"))?
        .take(MAX_POLICY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read the {what}"))?;
    ensure!(
        u64::try_from(bytes.len())? <= MAX_POLICY_FILE_BYTES,
        "the {what} exceeds 1 MiB"
    );
    Ok(bytes)
}

/// A secret key: a file that only this account can read or write.
fn read_secret_file(path: &Path, what: &str) -> Result<Zeroizing<Vec<u8>>> {
    let file = local_file::open_private_read(path).with_context(|| format!("open the {what}"))?;
    read_key_bytes(file, what)
}

fn read_key_bytes(file: std::fs::File, what: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read the {what}"))?;
    ensure!(
        u64::try_from(bytes.len())? <= MAX_KEY_FILE_BYTES,
        "the {what} is too large to be a key"
    );
    Ok(bytes)
}

/// A public key: it may be published, and what matters is that no other account can replace it.
fn read_public_key(path: &Path) -> Result<PublicKey> {
    let file = local_file::open_trusted_read(path).context("open the public key")?;
    let bytes = read_key_bytes(file, "public key")?;
    ensure!(
        bytes.len() == 32,
        "a public key file holds exactly 32 bytes"
    );
    PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bytes).context("not an Ed25519 public key")
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tatarus_wal::ReplicationMode;

    use super::*;

    #[test]
    fn revocation_history_defaults_and_explicit_plans_use_the_same_validation() {
        let value = json!({"host":"127.0.0.1","port":8443,"authority":"spiffe://prod.example/revocation",
            "cluster":"production","entry_key":"/entry","freshness_key":"/freshness"});
        let legacy: RevocationFiles = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(legacy.journal_budget, JournalBudget::DEFAULT);
        let mut planned = value;
        planned["journal_budget"] = json!({"max_entries":45200,"reserved_bytes":370278400});
        let files: RevocationFiles = serde_json::from_value(planned.clone()).unwrap();
        assert_eq!(files.journal_budget.validate().unwrap().max_entries, 45_200);
        planned["journal_budget"]["reserved_bytes"] = json!(8192);
        let files: RevocationFiles = serde_json::from_value(planned).unwrap();
        assert!(files.journal_budget.validate().is_err());
    }

    fn wal(replicas: usize, quorum: Option<usize>) -> WalFiles {
        let peers: Vec<_> = (0..replicas)
            .map(|n| {
                json!({
                    "host": "127.0.0.1",
                    "port": 7000_usize.saturating_add(n),
                    "identity": format!("spiffe://prod.example/ns/wal/sa/replica-{n}"),
                })
            })
            .collect();
        serde_json::from_value(json!({
            "replicas": peers,
            "quorum": quorum,
            "node_key": "/k",
            "node_chain": "/c",
        }))
        .unwrap()
    }

    #[test]
    fn one_replica_is_the_standalone_topology_and_says_so() {
        let mode = |files: WalFiles| files.replication().unwrap().mode();
        assert_eq!(mode(wal(1, None)), ReplicationMode::Single);
        assert_eq!(mode(wal(1, Some(1))), ReplicationMode::Single);
    }

    #[test]
    fn an_existing_selector_keeps_one_reader_until_explicit_opt_in() {
        let wal = wal(3, Some(2));
        let mut feed: FeedFiles = serde_json::from_value(json!({
            "replica": {"host": "127.0.0.1", "port": 7001,
                        "identity": "spiffe://prod.example/ns/wal/sa/replica-1"},
            "grants": [],
        }))
        .unwrap();
        assert!(feed.targets(&wal).unwrap() == std::slice::from_ref(&wal.replicas[1]));
        feed.all_replicas = true;
        assert!(feed.targets(&wal).unwrap() == wal.replicas);
        feed.replica.port = 7002;
        assert!(feed.targets(&wal).is_err());
    }

    #[test]
    fn quorum_readers_preserve_the_grants_for_each_kind_of_statement() {
        let wal = wal(3, Some(2));
        let feed: FeedFiles = serde_json::from_value(json!({
            "replica": {"host": "127.0.0.1", "port": 7001,
                        "identity": "spiffe://prod.example/ns/wal/sa/replica-1"},
            "all_replicas": true,
            "grants": [
                {"workload": "spiffe://prod.example/ns/tg/sa/processor",
                 "kinds": ["dispatch_intent", "dispatch_outcome"]},
                {"workload": "spiffe://prod.example/ns/tg/sa/other",
                 "kinds": ["dispatch_outcome"]},
            ],
        }))
        .unwrap();
        let processor = &feed.grants[0].workload;
        let other = &feed.grants[1].workload;
        assert_eq!(feed.targets(&wal).unwrap().len(), 3);
        let grants = feed.grants();
        assert!(grants.may_write_kind(processor, StatementKind::DispatchIntent));
        assert!(!grants.may_write_kind(other, StatementKind::DispatchIntent));
        for writer in [processor, other] {
            assert!(grants.may_write_kind(writer, StatementKind::DispatchOutcome));
        }
    }

    #[test]
    fn several_replicas_need_a_stated_strict_majority() {
        assert_eq!(
            wal(3, Some(2)).replication().unwrap().mode(),
            ReplicationMode::Quorum {
                replicas: 3,
                quorum: 2
            }
        );
        // Not stated, not a majority, or more than there are: all refused.
        assert!(wal(3, None).replication().is_err());
        assert!(wal(3, Some(1)).replication().is_err());
        assert!(wal(4, Some(2)).replication().is_err());
        assert!(wal(3, Some(4)).replication().is_err());
        assert!(wal(1, Some(2)).replication().is_err());
        assert!(wal(0, None).replication().is_err());
    }

    #[test]
    fn the_transport_gives_a_handler_the_process_deadline_and_a_margin_and_not_a_minute() {
        let limits = transport_limits(Duration::from_millis(250));
        assert_eq!(limits.request_timeout, Duration::from_millis(1250));
        // Everything else is the library's own.
        let default = ServerLimits::default();
        assert_eq!(limits.idle_timeout, default.idle_timeout);
        assert_eq!(limits.first_request_timeout, default.first_request_timeout);
        assert_eq!(limits.header_read_timeout, default.header_read_timeout);
        assert_eq!(limits.tls_handshake_timeout, default.tls_handshake_timeout);
        assert_eq!(
            limits.max_concurrent_streams,
            default.max_concurrent_streams
        );
        assert!(limits.request_timeout < default.request_timeout);
    }

    /// The account and group this process runs as, as the kernel reports them to a peer.
    fn own_account() -> (u32, u32) {
        let (stream, _other) = tokio::net::UnixStream::pair().unwrap();
        let credentials = stream.peer_cred().unwrap();
        (credentials.uid(), credentials.gid())
    }

    /// Loads the identity from an agent that is this process's own account: it accepts a
    /// connection, says nothing and hangs up. What the result shows is whether the check on its
    /// account passed, which is decided before the agent is asked for anything.
    async fn load_from_a_silent_agent(uid: Option<u32>, gid: Option<u32>) -> anyhow::Error {
        let dir = tempfile::TempDir::new().unwrap();
        let socket = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let agent = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let files: WorkloadFiles = serde_json::from_value(json!({
            "workload_api_socket": socket,
            "spiffe_id": "spiffe://prod.example/ns/tatarus-system/sa/token-service",
            "spire_agent_uid": uid,
            "spire_agent_gid": gid,
        }))
        .unwrap();
        let error = IdentityFiles::Workload(files).load().await.err().unwrap();
        agent.abort();
        error
    }

    fn refused_by_policy(error: &anyhow::Error) -> bool {
        matches!(
            error.downcast_ref::<tatarus_net::workload::WorkloadApiError>(),
            Some(tatarus_net::workload::WorkloadApiError::PeerCredentials)
        )
    }

    #[tokio::test]
    async fn an_agent_that_is_not_the_configured_account_is_refused_before_it_is_asked_anything() {
        let (uid, gid) = own_account();
        // Another account: whatever it would have said is not read.
        let error = load_from_a_silent_agent(Some(uid.wrapping_add(1)), None).await;
        assert!(refused_by_policy(&error), "{error:#}");
        // The right account and another group.
        let error = load_from_a_silent_agent(Some(uid), Some(gid.wrapping_add(1))).await;
        assert!(refused_by_policy(&error), "{error:#}");
        // The right account, with or without its group, passes the check: what fails after it is
        // the agent that says nothing, and that is a different error.
        for group in [None, Some(gid)] {
            let error = load_from_a_silent_agent(Some(uid), group).await;
            assert!(!refused_by_policy(&error), "{error:#}");
        }
    }

    #[tokio::test]
    async fn a_missing_account_is_a_refusal_and_not_an_unchecked_agent() {
        let (_, gid) = own_account();
        // `load` is only reached by a configuration that `validate` let through, but it does not
        // rely on that: with no account it refuses and never connects.
        for group in [None, Some(gid)] {
            let error = load_from_a_silent_agent(None, group).await;
            assert!(
                format!("{error:#}").contains("spire_agent_uid is required"),
                "{error:#}"
            );
            assert!(!refused_by_policy(&error));
        }
    }

    fn admission(text: &str) -> Result<AdmissionLimits> {
        let files: AdmissionFiles = parse_as(text.as_bytes(), &Limits::DEFAULT)?;
        files.limits()
    }

    #[test]
    fn an_allowance_that_is_left_out_is_the_default_and_one_that_is_written_is_used() {
        assert_eq!(admission("{}").unwrap(), AdmissionLimits::default());
        // `null` is a member that is left out, here as everywhere in the file: it is the
        // default, which is a limit, and not the absence of one.
        assert_eq!(
            admission(r#"{"agent":null}"#).unwrap(),
            AdmissionLimits::default()
        );
        let limits = admission(r#"{"agent":{"burst":5,"per_minute":7}}"#).unwrap();
        assert_eq!((limits.agent.burst(), limits.agent.per_minute()), (5, 7));
        assert_eq!(limits.edge, AdmissionLimits::DEFAULT_EDGE);
        assert_eq!(limits.gateway, AdmissionLimits::DEFAULT_GATEWAY);
        let limits = admission(
            r#"{"agent":{"burst":1,"per_minute":2},"edge":{"burst":3,"per_minute":4},"gateway":{"burst":5,"per_minute":6}}"#,
        )
        .unwrap();
        assert_eq!((limits.edge.burst(), limits.edge.per_minute()), (3, 4));
        assert_eq!((limits.agent.burst(), limits.agent.per_minute()), (1, 2));
        assert_eq!(
            (limits.gateway.burst(), limits.gateway.per_minute()),
            (5, 6)
        );
    }

    #[test]
    fn an_allowance_of_nothing_or_of_no_limit_is_refused_and_says_which() {
        for (text, member) in [
            (r#"{"edge":{"burst":0,"per_minute":60}}"#, "admission.edge"),
            (
                r#"{"agent":{"burst":60,"per_minute":0}}"#,
                "admission.agent",
            ),
            (
                r#"{"gateway":{"burst":100001,"per_minute":60}}"#,
                "admission.gateway",
            ),
            (
                r#"{"gateway":{"burst":60,"per_minute":6000001}}"#,
                "admission.gateway",
            ),
        ] {
            let error = admission(text).unwrap_err();
            assert!(format!("{error:#}").contains(member), "{text}: {error:#}");
        }
        // A member this version does not know, a number that is not one, and a kind with half
        // an allowance are not read as a default.
        for text in [
            r#"{"agents":{"burst":1,"per_minute":1}}"#,
            r#"{"agent":{"burst":1,"per_minute":1,"per_second":1}}"#,
            r#"{"agent":{"burst":1}}"#,
            r#"{"agent":{"burst":-1,"per_minute":1}}"#,
            r#"{"agent":{"burst":1.5,"per_minute":1}}"#,
            r#"{"agent":{"burst":"1","per_minute":1}}"#,
        ] {
            assert!(admission(text).is_err(), "{text}");
        }
    }

    #[test]
    fn identity_files_choose_one_source() {
        let native = json!({
            "workload_api_socket": "/run/spire/agent.sock",
            "spiffe_id": "spiffe://prod.example/ns/tatarus-system/sa/token-service"
        });
        assert!(matches!(
            serde_json::from_value::<IdentityFiles>(native.clone()),
            Ok(IdentityFiles::Workload(_))
        ));
        let mut mixed = native;
        mixed
            .as_object_mut()
            .unwrap()
            .insert("certificate_chain".into(), json!("/cert.pem"));
        assert!(serde_json::from_value::<IdentityFiles>(mixed).is_err());
    }

    fn key_file(bytes: &[u8], mode: u32) -> (tempfile::TempDir, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key.pub");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, path)
    }

    #[test]
    fn a_public_key_file_is_one_ed25519_key_and_nothing_else() {
        let real = SigningKey::generate(SignatureAlgorithm::Ed25519)
            .unwrap()
            .public_key();
        let (_dir, path) = key_file(real.as_bytes(), 0o600);
        assert_eq!(read_public_key(&path).unwrap().as_bytes(), real.as_bytes());

        // A short or long file is not padded or truncated into a key, and a hex or PEM rendering
        // of the same key is not accepted as raw bytes: the format is the one the revocation
        // service publishes, and anything else is a deployment mistake to surface at start.
        for wrong in [
            &real.as_bytes()[..31],
            &[real.as_bytes(), &[0]].concat()[..],
            b"",
        ] {
            let (_dir, path) = key_file(wrong, 0o600);
            assert!(read_public_key(&path).is_err(), "{} bytes", wrong.len());
        }
    }

    #[test]
    fn a_public_key_file_that_others_can_write_is_not_trusted() {
        // The replica's entry key decides which revocations are believed, so a file another
        // account could replace is as dangerous as a forged key.
        let real = SigningKey::generate(SignatureAlgorithm::Ed25519)
            .unwrap()
            .public_key();
        for mode in [0o666, 0o662, 0o622] {
            let (_dir, path) = key_file(real.as_bytes(), mode);
            assert!(read_public_key(&path).is_err(), "mode {mode:o}");
        }
    }
}
