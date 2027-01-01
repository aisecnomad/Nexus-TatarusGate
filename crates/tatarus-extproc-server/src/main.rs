//! The processing server as a service.
//!
//! `serve` answers Envoy's `ext_authz` and `ext_proc` services for the
//! governed routes of one trust domain, over gRPC on mutual TLS, with the
//! Release 1a [`Deployment`]: the signed Registry, trust roots and Token
//! Service working certificates; the decision Engine over the signed platform
//! policy bundle; a revocation replica kept current from the authority's
//! distribution service; and the dispatch recorder, which signs intents and
//! outcomes with the node's audit key and writes them to the WAL replicas.
//!
//! Envoy's `ext_authz` filter for a governed route must set
//! `include_peer_certificate: true` and `encode_raw_headers: true`; a `Check`
//! with its headers in the map form is refused (see the crate's
//! documentation).
//!
//! Nothing is served until every input has verified. At start the server
//! refuses trust roots that are not the pinned document, a Registry or policy
//! bundle that is not signed by enough reviewers or is older than one this
//! node accepted, a bundle proved against another Cedar schema than the one
//! the Registry generates, an empty working-certificate set, a node key that
//! others can read, a node chain that claims hardware custody for a key held
//! in a file, and a node chain for another workload or pod than the one this
//! node's certificate names. Until the feed has verified a heartbeat from
//! the revocation authority, every call is refused.
//!
//! `SIGHUP` reloads the trust roots, the Registry and the working
//! certificates as one unit, the node's audit key and chain, and the
//! workload identity. A reload that fails keeps what is in use and says so on
//! stderr. The workload identity is also re-read every
//! [`IDENTITY_RELOAD_INTERVAL`], and is held to the SPIFFE ID it started
//! with.
//!
//! What the server and its libraries log at `INFO` or above goes to stderr,
//! one line an event, with every value from a peer quoted and escaped (see
//! [`tatarus_extproc_server::log`]): the reason behind a refusal, and a
//! filter configured in a way the server cannot use. The process's own
//! start, reload and feed messages are plain lines beside them.
//!
//! At gate 7 the server asks the Token Service, over mutual TLS, for a token
//! for the route's backend as the agent whose certificate Envoy forwarded
//! ([`TokenServiceExchange`]). The Token Service binds that token to the
//! certificate presented on that call. The backend accepts it only from a
//! connection that presents the same certificate, and that connection is
//! Envoy's. Pass `--envoy-client-certificate-chain` and
//! `--envoy-client-private-key` for that certificate. Those files are a
//! different key from this server's listener key, so Envoy does not hold the
//! key that identifies this process. Without those flags, token exchange
//! presents this server's own certificate and Envoy must present that same
//! certificate upstream.
//!
//! Release 1a limits, stated:
//!
//! - Exchange serves operation-bound, low-impact reads. An optional signed
//!   grant can bind the annotation task and record. The human ticket and
//!   agent proof still require the trusted approval host before a write.
//!   Only `--engineering-approval-pilot` co-hosts it with the Token Service.
//!   That mode shares both identities, accepts one private confirmation,
//!   and drains on expiry or SIGHUP. Keep it isolated from production.
//! - A changed policy bundle takes effect at the next start. Replacing the
//!   Engine while it runs would discard its budget ledger, which is held in
//!   memory; so does a restart.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr"
)]

mod pilot;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tatarus_core::{Clock, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain};
use tatarus_dispatch_record::{DEFAULT_MAX_CALL_WINDOW, DispatchRecorder, RecorderConfig};
use tatarus_engine::{BudgetLedger, BudgetPolicy, DecisionEngine, GrantJournal};
use tatarus_extproc_server::approval_host::annotation::AnnotationAdmission;
use tatarus_extproc_server::deployment::{
    CallerLimits, Deployment, DeploymentConfig, MtlsInventory, PostgresGrantCounter,
    PostgresGrantCounterConfig, RelationshipRecordCheck, SecurityAdapters, TokenServiceExchange,
    WorkingKeyPolicy, attach_gates,
};
use tatarus_extproc_server::feed::{FeedEvent, follow};
use tatarus_extproc_server::files::{
    InputPaths, Inputs, check_node_identity, load_node_and_audit_signer,
    load_revocation_journal_budget, read_public_key,
};
use tatarus_extproc_server::write_control::{
    DEFAULT_DESK_TIMEOUT, WriteAuthorityApi, WriteAuthorityConfig,
};
use tatarus_extproc_server::{ProcessingServer, ServerSettings};
use tatarus_mcp::Implementation;
use tatarus_net::{
    Address, Client, IdentityPaths, IdentitySource, ServerLimits, ServerTlsPolicy, serve,
    server_config,
};
use tatarus_revocation_api::DistributionClient;
use tatarus_token_api::{TokenServiceClient, verified_working_certificates};
use tatarus_wal::outbox::OutcomeJournal;
use tatarus_wal::{MtlsTransport, ReplicaSpec, Replication, WalClient};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// How often the identity files are checked for a renewed certificate.
const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// How long one control-plane working-certificate fetch may take. Startup and
/// reload calls open a cold mutual-TLS connection to the Token Service rather
/// than sitting on an Envoy request's 250 ms hot-path exchange budget.
const WORKING_CERTIFICATE_REFRESH_DEADLINE: Duration = Duration::from_secs(2);

/// The name this gateway gives itself in `_meta` of forwarded calls.
const IMPLEMENTATION_NAME: &str = "tatarus-gateway";

/// How long the exchange port blocks a call beyond the exchange deadline,
/// waiting for the client's own answer: `tatarus_extproc`'s port waits this
/// much longer, so a message timeout must leave room for it.
const EXCHANGE_GRACE: Duration = Duration::from_millis(100);

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Answer Envoy's external authorizer and external processor.
    Serve(Box<ServeArgs>),
    /// Run the separate durable receipt-ledger process on a peer-checked Unix socket.
    AuditLedger(tatarus_extproc_server::audit_receiver::Args),
}

/// Keep the selected key source constant through every SIGHUP.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct NodeKeyArgs {
    /// Owner-private raw 32-byte Ed25519 seed for evaluation custody.
    #[arg(long)]
    node_key: Option<PathBuf>,
    /// Trusted JSON settings for an Ed25519 WAL key on a hardware token.
    #[arg(long)]
    node_pkcs11: Option<PathBuf>,
}

impl NodeKeyArgs {
    fn load(
        &self,
        chain: &std::path::Path,
        roots: &tatarus_trust::TrustRoots,
        now: tatarus_core::UnixMillis,
    ) -> Result<(tatarus_wal::NodeSigner, Arc<dyn tatarus_crypto::Signer>)> {
        match (&self.node_key, &self.node_pkcs11) {
            (Some(file), None) => Ok(load_node_and_audit_signer(file, chain, roots, now)?),
            (None, Some(config)) => {
                tatarus_tokend::config::load_hardware_node_signer(config, chain, roots, now)
            }
            _ => bail!("select exactly one node audit key source"),
        }
    }
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Trusted directory with one independently authorized annotation and three public pins.
    /// A task alone cannot approve a write.
    #[arg(long)]
    annotation_task: Option<PathBuf>,
    /// Private directory with grant.json and request.json for the same signed task.
    #[arg(
        long,
        requires_all = ["annotation_task", "approval_origin", "approval_rp_id", "security_adapters"],
        conflicts_with = "evaluation_adapters"
    )]
    annotation_authority: Option<PathBuf>,
    /// Independently pinned HTTPS origin for WebAuthn task-grant verification.
    #[arg(long, requires = "approval_rp_id")]
    approval_origin: Option<String>,
    /// Exact relying-party host for `--approval-origin`.
    #[arg(long, requires = "approval_origin")]
    approval_rp_id: Option<String>,
    /// Opt-in dedicated mutual-TLS listener for the deployed multi-pod
    /// write-authority control plane (`POST /v1/task-grants`,
    /// `POST /v1/write-ceremonies`, `POST /v1/write-ceremonies/{id}/commit`).
    /// Must be distinct from `--listen` and mutually exclusive with
    /// `--engineering-approval-pilot`. With `--security-adapters`, configure
    /// either `--grant-counter-dir` or `--grant-counter-postgres`.
    #[arg(
        long,
        conflicts_with = "engineering_approval_pilot",
        requires_all = [
            "approval_desk_address",
            "approval_origin",
            "approval_rp_id",
            "task_grant_caller",
            "write_ceremony_caller",
        ]
    )]
    write_authority_listen: Option<SocketAddr>,
    /// The Token Service's hosted Approval Desk endpoint (`tokend:8444`), as
    /// `host:port`. Must prove `--token-service` and be distinct from
    /// `--token-service-address`.
    #[arg(long, requires = "write_authority_listen")]
    approval_desk_address: Option<String>,
    /// SPIFFE ID allowed to call `POST /v1/task-grants` on
    /// `--write-authority-listen`. Repeat for each issuer workload.
    #[arg(long = "task-grant-caller", requires = "write_authority_listen")]
    task_grant_caller: Vec<String>,
    /// SPIFFE ID allowed to call `POST /v1/write-ceremonies` and
    /// `POST /v1/write-ceremonies/{id}/commit` on `--write-authority-listen`.
    /// Repeat for each calling agent workload.
    #[arg(long = "write-ceremony-caller", requires = "write_authority_listen")]
    write_ceremony_caller: Vec<String>,
    /// Isolated engineering only. Share process authority with the Token
    /// Service for one supervised annotation. Use an absolute private
    /// directory path. Both listeners default to loopback-only admission
    /// unless the test Pod listener is enabled.
    #[arg(long, requires_all = ["annotation_authority", "refresh_working_certificates",
        "envoy_client_certificate_chain", "envoy_client_private_key", "security_adapters"],
        conflicts_with = "evaluation_adapters")]
    engineering_approval_pilot: Option<PathBuf>,
    /// Pre-provisioned private directory for single-host durable task-grant
    /// cumulative counters (`GrantJournal`). Mutually exclusive with
    /// `--grant-counter-postgres`.
    #[arg(long, conflicts_with = "grant_counter_postgres")]
    grant_counter_dir: Option<PathBuf>,
    /// Private persistent directory for single-instance budget, behavior and
    /// open-operation accounting. Required with --security-adapters.
    #[arg(long)]
    accounting_dir: Option<PathBuf>,
    /// Create the first accounting snapshot once. Refuses an existing marker;
    /// subsequent starts must omit this flag and resume the same directory.
    #[arg(long, requires = "accounting_dir")]
    initialize_accounting: bool,
    /// Private JSON configuration for a multi-host transactional PostgreSQL
    /// task-grant counter (`tatarus_proof.debit_grant`). Mutually exclusive
    /// with `--grant-counter-dir`.
    #[arg(long, conflicts_with = "grant_counter_dir")]
    grant_counter_postgres: Option<PathBuf>,
    /// Test-environment only (ADR 0035). Permit the approval pilot to listen
    /// on a Pod address while the embedded Token Service stays on loopback.
    #[arg(long, requires = "engineering_approval_pilot")]
    test_environment_approval_listen: bool,
    /// Test-environment only (ADR 0035). Accept evaluation custody for the
    /// approved write. Production still refuses that custody.
    #[arg(long, requires = "engineering_approval_pilot")]
    test_environment_evaluation_custody: bool,
    /// The address to accept Envoy on.
    #[arg(long, default_value = "0.0.0.0:9443")]
    listen: SocketAddr,
    /// This workload's certificate chain, leaf first.
    #[arg(long)]
    certificate_chain: PathBuf,
    /// This workload's private key. Group and others must have no access.
    #[arg(long)]
    private_key: PathBuf,
    /// Certificate Envoy presents to the connector. Set only together with
    /// `--envoy-client-private-key`. Token exchange presents this certificate
    /// instead of this server's, so Envoy does not need this server's key.
    #[arg(
        long,
        visible_alias = "sender-certificate-chain",
        requires = "envoy_client_private_key"
    )]
    envoy_client_certificate_chain: Option<PathBuf>,
    /// Private key for `--envoy-client-certificate-chain`. Group and others
    /// must have no access. It must name a different SPIFFE ID from this server.
    #[arg(
        long,
        visible_alias = "sender-private-key",
        requires = "envoy_client_certificate_chain"
    )]
    envoy_client_private_key: Option<PathBuf>,
    /// Optional trust bundle for the forwarding client. Defaults to the workload bundle.
    #[arg(long, requires = "envoy_client_certificate_chain")]
    sender_trust_bundle: Option<PathBuf>,
    /// Check the enrolled sender identity against the configured SPIFFE ID.
    #[arg(long, requires = "envoy_client_certificate_chain")]
    sender_identity: Option<String>,
    /// The trust bundle peers are verified against.
    #[arg(long)]
    trust_bundle: PathBuf,
    /// The trust domain of this deployment.
    #[arg(long)]
    trust_domain: String,
    /// The SPIFFE ID of an Envoy instance that may consult this server.
    /// Repeat it for each instance. Its certificate must name its pod.
    #[arg(long = "envoy", required = true)]
    envoys: Vec<String>,
    /// The Token Service's issuer URI.
    #[arg(long)]
    issuer: String,
    /// The Token Service's SPIFFE ID, which certifies the working keys.
    #[arg(long)]
    token_service: String,
    /// The Token Service's exchange endpoint, as host:port. It must prove
    /// the SPIFFE ID in `--token-service`.
    #[arg(long)]
    token_service_address: String,
    /// Fetch current signing certificates over pinned mTLS before listening,
    /// then refresh every five seconds. Failed refreshes retain only the old
    /// certificates, whose original validity windows are still enforced.
    #[arg(long)]
    refresh_working_certificates: bool,
    /// How long one token exchange may take, in milliseconds. The
    /// architecture gives the Token Service 250 ms; after it the call is
    /// refused with 503.
    #[arg(long, default_value_t = 250)]
    exchange_deadline_ms: u64,
    /// Maximum time to obtain a complete authenticated MCP tool list, in milliseconds.
    #[arg(long, default_value_t = 250)]
    inventory_deadline_ms: u64,
    /// The signed trust-roots document.
    #[arg(long)]
    trust_roots: PathBuf,
    /// The SHA-256 the trust-roots document must have, 64 hex characters.
    #[arg(long)]
    trust_roots_sha256: String,
    /// The signed Registry.
    #[arg(long)]
    registry: PathBuf,
    /// The Token Service's published working certificates: a JSON array of
    /// DSSE envelopes.
    #[arg(long)]
    working_certificates: PathBuf,
    /// The signed platform policy bundle.
    #[arg(long)]
    policy_bundle: PathBuf,
    /// A directory that only this user can write and that survives a
    /// restart. Holds the version guards, policy floor and outcome journal.
    #[arg(long)]
    state_dir: PathBuf,
    /// The revocation authority's distribution service, as host:port.
    #[arg(long)]
    revocation_authority: String,
    /// The SPIFFE ID the revocation authority must prove.
    #[arg(long)]
    revocation_authority_id: String,
    /// The revocation cluster the authority signs for.
    #[arg(long)]
    revocation_cluster: String,
    /// The authority's entry-signing public key: a raw 32-byte Ed25519 key.
    #[arg(long)]
    revocation_entry_key: PathBuf,
    /// The authority's heartbeat-signing public key: a raw 32-byte Ed25519
    /// key.
    #[arg(long)]
    revocation_freshness_key: PathBuf,
    /// Optional owner-controlled JSON history plan, shared with the revocation authority.
    #[arg(long)]
    revocation_journal_budget: Option<PathBuf>,
    /// A write-ahead log replica, as host:port=SPIFFE-ID. Repeat it for each
    /// replica.
    #[arg(long = "wal-replica", required = true)]
    wal_replicas: Vec<String>,
    /// How many replicas must acknowledge a record. Defaults to a strict
    /// majority.
    #[arg(long)]
    wal_quorum: Option<usize>,
    /// How long one write to the replicas may take, in milliseconds.
    #[arg(long, default_value_t = 15)]
    wal_deadline_ms: u64,
    /// How long a call waits for its intent to be durable, in milliseconds.
    #[arg(long, default_value_t = 1_000)]
    intent_wait_ms: u64,
    #[command(flatten)]
    node_key: NodeKeyArgs,
    /// The chain that certifies the node's audit key, as JSON.
    #[arg(long)]
    node_chain: PathBuf,
    /// Envoy's `message_timeout` for the route's external processor, in
    /// milliseconds. Each call's intent records it as the call's deadline,
    /// so it must be the value in Envoy's configuration.
    #[arg(long)]
    message_timeout_ms: u64,
    /// The budget units a call reserves before the Engine settles it.
    #[arg(long, default_value_t = 1)]
    estimated_units: u64,
    /// How many calls may be between `Check` and the end of their request
    /// path at once.
    #[arg(long, default_value_t = 256)]
    max_in_flight: usize,
    /// How many of those calls one tenant may have. A tenant is the namespace
    /// in the caller's SPIFFE ID. Defaults to a quarter of `--max-in-flight`,
    /// rounded up.
    #[arg(long)]
    max_in_flight_per_tenant: Option<usize>,
    /// How many of a tenant's calls one delegation tree may have. Defaults to
    /// 16, or to the tenant's limit if that is lower.
    #[arg(long)]
    max_in_flight_per_tree: Option<usize>,
    /// JSON file that arms the OPA advisor, relationship gate, receipt spool
    /// and vault broker. The process does not listen without it unless
    /// `--evaluation-adapters` is set.
    #[arg(long)]
    security_adapters: Option<PathBuf>,
    /// Evaluation only: start without those adapters. Refused together with
    /// `--security-adapters`.
    #[arg(long)]
    evaluation_adapters: bool,
    /// Test environment only. Report two decision hashes from one released
    /// tool list for publication replay. Requires evaluation trust roots.
    #[arg(
        long,
        requires = "evaluation_adapters",
        conflicts_with = "security_adapters"
    )]
    test_environment_publication_check: bool,
    /// Access-document version the WAL quorum must acknowledge. Required
    /// when more than one replica is configured.
    #[arg(long)]
    wal_access_version: Option<u64>,
    /// SHA-256 of that access document, 64 hex characters. Required with
    /// `--wal-access-version`.
    #[arg(long)]
    wal_access_sha256: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // First, so that what the server and its libraries log from here on
    // reaches standard error: a refusal's reason, a misconfigured filter.
    if let Err(error) = tatarus_extproc_server::log::install() {
        eprintln!("tatarus-extproc-server: no log: {error}");
    }
    match Args::parse().command {
        Command::Serve(args) => Box::pin(run(*args)).await,
        Command::AuditLedger(args) => tatarus_extproc_server::audit_receiver::run(args).await,
    }
}

/// Apply the same durable grant-counter requirement as the armed Helm deployment.
fn check_write_counter(
    adapters: Option<&Path>,
    authority: Option<SocketAddr>,
    directory: Option<&Path>,
    postgres: Option<&Path>,
) -> Result<()> {
    if adapters.is_some() && authority.is_some() {
        let counter = directory.xor(postgres);
        ensure!(
            counter.is_some_and(|path| !path.as_os_str().is_empty()),
            "--write-authority-listen with --security-adapters requires exactly one of \
             --grant-counter-dir or --grant-counter-postgres"
        );
    }
    Ok(())
}

async fn run(args: ServeArgs) -> Result<()> {
    // Installed before anything else: until a handler is installed, SIGHUP's
    // default action ends the process, so a reload sent while the server
    // starts would stop it instead.
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("SIGINT handler")?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    // Every flag is checked before a file is read or a version guard moves.
    let trust_domain = TrustDomain::parse(&args.trust_domain).context("--trust-domain")?;
    let envoys = args
        .envoys
        .iter()
        .map(|id| SpiffeId::parse(id).with_context(|| format!("--envoy {id}")))
        .collect::<Result<BTreeSet<_>>>()?;
    for envoy in &envoys {
        ensure!(
            envoy.trust_domain() == trust_domain.as_str(),
            "--envoy {envoy} is not in {trust_domain}"
        );
    }
    let message_timeout = Duration::from_millis(args.message_timeout_ms);
    ensure!(
        !message_timeout.is_zero() && message_timeout <= DEFAULT_MAX_CALL_WINDOW,
        "--message-timeout-ms must be above zero and at most {} ms, the longest call the recorder \
         accepts",
        DEFAULT_MAX_CALL_WINDOW.as_millis()
    );
    ensure!(args.max_in_flight > 0, "--max-in-flight must be above zero");
    ensure!(
        args.max_in_flight <= tokio::sync::Semaphore::MAX_PERMITS,
        "--max-in-flight exceeds the worker semaphore limit of {}",
        tokio::sync::Semaphore::MAX_PERMITS
    );
    let caller_limits = CallerLimits::new(
        args.max_in_flight,
        args.max_in_flight_per_tenant,
        args.max_in_flight_per_tree,
    )
    .context("--max-in-flight-per-tenant and --max-in-flight-per-tree")?;
    let intent_wait = Duration::from_millis(args.intent_wait_ms);
    let exchange_deadline = Duration::from_millis(args.exchange_deadline_ms);
    ensure!(
        !exchange_deadline.is_zero(),
        "--exchange-deadline-ms must be above zero"
    );
    let inventory_deadline = Duration::from_millis(args.inventory_deadline_ms);
    ensure!(
        !inventory_deadline.is_zero(),
        "--inventory-deadline-ms must be above zero"
    );
    // The request body's message waits on inventory, intent and then on its
    // exchange. Envoy ends a stream whose message is not answered within
    // its timeout, so a timeout shorter than the waits would end calls the
    // server is still answering. With the bound on the message timeout
    // above, this also bounds the waits.
    let waits = intent_wait
        .checked_add(inventory_deadline)
        .and_then(|waits| waits.checked_add(exchange_deadline))
        .and_then(|waits| waits.checked_add(EXCHANGE_GRACE))
        .context("--inventory-deadline-ms, --intent-wait-ms and --exchange-deadline-ms")?;
    ensure!(
        message_timeout > waits,
        "--message-timeout-ms must be longer than --inventory-deadline-ms, --intent-wait-ms and --exchange-deadline-ms \
         together, plus {} ms",
        EXCHANGE_GRACE.as_millis()
    );
    let token_service = SpiffeId::parse(&args.token_service).context("--token-service")?;
    let token_service_address =
        parse_address(&args.token_service_address).context("--token-service-address")?;
    let config = DeploymentConfig {
        issuer: ResourceUri::parse(&args.issuer).context("--issuer")?,
        token_service: token_service.clone(),
        implementation: Implementation::new(IMPLEMENTATION_NAME, env!("CARGO_PKG_VERSION"))
            .context("implementation name")?,
        message_timeout,
        intent_wait,
        estimated_units: args.estimated_units,
        caller_limits,
    };
    let authority = parse_address(&args.revocation_authority).context("--revocation-authority")?;
    let authority_id =
        SpiffeId::parse(&args.revocation_authority_id).context("--revocation-authority-id")?;
    let replication = replication(&args.wal_replicas, args.wal_quorum)?;
    let journal_dir = args.state_dir.join("dispatch-outcomes");
    if args.test_environment_evaluation_custody {
        eprintln!(
            "tatarus-extproc-server: test-environment evaluation custody is enabled; \
             production qualification still refuses this custody"
        );
    }
    let pilot_bind = args
        .engineering_approval_pilot
        .map(|directory| {
            pilot::check_binds_for(
                args.listen,
                &args.token_service_address,
                args.test_environment_approval_listen,
            )
            .map(|bind| (directory, bind))
        })
        .transpose()?;
    if args.evaluation_adapters && args.security_adapters.is_some() {
        bail!("--evaluation-adapters cannot be combined with --security-adapters");
    }
    if !args.evaluation_adapters && args.security_adapters.is_none() {
        bail!(
            "security adapters are required; pass --security-adapters, or --evaluation-adapters \
             for an evaluation process that does not enforce Gate 5, the OPA advisor, the \
             receipt spool or the vault broker"
        );
    }
    ensure!(
        args.security_adapters.is_none() || args.accounting_dir.is_some(),
        "--security-adapters requires --accounting-dir on persistent storage; initialize once with --initialize-accounting and resume without that flag"
    );
    check_write_counter(
        args.security_adapters.as_deref(),
        args.write_authority_listen,
        args.grant_counter_dir.as_deref(),
        args.grant_counter_postgres.as_deref(),
    )?;
    let roots = Sha256Digest::from_hex(&args.trust_roots_sha256).context("--trust-roots-sha256")?;
    let paths = InputPaths {
        trust_roots: args.trust_roots,
        trust_roots_sha256: roots,
        registry: args.registry,
        working_certificates: args.working_certificates,
        policy_bundle: args.policy_bundle,
        state_directory: args.state_dir,
    };

    let revocation_journal_budget =
        load_revocation_journal_budget(args.revocation_journal_budget.as_deref())
            .context("--revocation-journal-budget")?;

    // Pinned to the SPIFFE ID it starts with: the audit key is certified for
    // that workload, and a reload must not make this node another one.
    let sender_bundle = args
        .sender_trust_bundle
        .unwrap_or_else(|| args.trust_bundle.clone());
    let identity_paths = IdentityPaths {
        certificate_chain: args.certificate_chain,
        private_key: args.private_key,
        trust_bundle: args.trust_bundle,
    };
    let (identity, exchange_identity) = match (
        args.envoy_client_certificate_chain,
        args.envoy_client_private_key,
    ) {
        (Some(certificate_chain), Some(private_key)) => {
            let pair = IdentitySource::from_files_separated(
                identity_paths,
                IdentityPaths {
                    certificate_chain,
                    private_key,
                    trust_bundle: sender_bundle,
                },
                clock.clone(),
            )
            .context("separated listener and sender identities")?;
            ensure!(
                pair.1.current().spiffe_id().trust_domain() == trust_domain.as_str(),
                "--envoy-client-certificate-chain is outside --trust-domain"
            );
            pair
        }
        (None, None) => {
            let identity = IdentitySource::from_files_pinned(identity_paths, clock.clone())
                .context("workload identity")?;
            (identity.clone(), identity)
        }
        _ => bail!(
            "--envoy-client-certificate-chain and --envoy-client-private-key must be set together"
        ),
    };
    if let Some(expected) = args.sender_identity {
        let expected = SpiffeId::parse(&expected).context("sender SPIFFE ID")?;
        ensure!(
            exchange_identity.current().spiffe_id() == &expected,
            "sender identity does not match its enrolled SPIFFE ID"
        );
    }

    if args.approval_origin.is_some()
        && args.annotation_authority.is_none()
        && args.write_authority_listen.is_none()
    {
        bail!(
            "--approval-origin and --approval-rp-id require --annotation-authority or \
             --write-authority-listen"
        );
    }
    let write_authority = if let Some(listen) = args.write_authority_listen {
        ensure!(
            !listen.ip().is_multicast(),
            "--write-authority-listen must not be a multicast address"
        );
        ensure!(
            listen != args.listen && (listen.port() == 0 || listen.port() != args.listen.port()),
            "--write-authority-listen must use a port distinct from --listen"
        );
        let desk_raw = args
            .approval_desk_address
            .as_deref()
            .context("--approval-desk-address")?;
        let approval_desk_address = parse_address(desk_raw).context("--approval-desk-address")?;
        ensure!(
            approval_desk_address != token_service_address,
            "--approval-desk-address must be distinct from --token-service-address"
        );
        let approval_origin = args
            .approval_origin
            .as_deref()
            .context("--approval-origin")?;
        let approval_rp_id = args.approval_rp_id.as_deref().context("--approval-rp-id")?;
        let relying_party = tatarus_approval::RelyingParty::new(approval_origin, approval_rp_id)
            .context("--approval-origin and --approval-rp-id")?;
        let origin_host = approval_origin
            .strip_prefix("https://")
            .and_then(|rest| rest.split(':').next())
            .unwrap_or("");
        ensure!(
            origin_host == relying_party.rp_id(),
            "--approval-rp-id must equal the --approval-origin host (APR-014)"
        );
        let self_id = identity.current().spiffe_id().clone();
        let sender_id = exchange_identity.current().spiffe_id().clone();
        let parse_callers = |values: &[String], flag: &str| -> Result<BTreeSet<SpiffeId>> {
            ensure!(!values.is_empty(), "{flag} must be specified at least once");
            let mut set = BTreeSet::new();
            for value in values {
                let id = SpiffeId::parse(value).with_context(|| format!("{flag} {value}"))?;
                ensure!(
                    id.trust_domain() == trust_domain.as_str(),
                    "{flag} {id} is not in {trust_domain}"
                );
                ensure!(
                    id != self_id && id != sender_id,
                    "{flag} {id} must not be the processor's own identity"
                );
                ensure!(
                    id != token_service,
                    "{flag} {id} must not be --token-service"
                );
                ensure!(
                    !envoys.contains(&id),
                    "{flag} {id} must not be an Envoy identity"
                );
                ensure!(
                    set.insert(id.clone()),
                    "duplicate SPIFFE ID in {flag}: {id}"
                );
            }
            Ok(set)
        };
        let task_grant_callers = parse_callers(&args.task_grant_caller, "--task-grant-caller")?;
        let write_ceremony_callers =
            parse_callers(&args.write_ceremony_caller, "--write-ceremony-caller")?;
        ensure!(
            task_grant_callers.is_disjoint(&write_ceremony_callers),
            "--task-grant-caller and --write-ceremony-caller must be disjoint"
        );
        Some(WriteAuthoritySpec {
            listen,
            config: WriteAuthorityConfig {
                approval_desk_address,
                token_service: token_service.clone(),
                relying_party,
                task_grant_callers,
                write_ceremony_callers,
                desk_timeout: DEFAULT_DESK_TIMEOUT,
            },
        })
    } else {
        None
    };

    // The signed state, every check of which runs before anything is served.
    let (inputs, mut loaded) =
        Inputs::open(paths, trust_domain.clone(), clock.now()).context("signed state")?;
    let wal_profile = tatarus_wal::WalProfile::for_deployment(
        &loaded.trust.roots,
        args.test_environment_evaluation_custody,
    )?;
    let mut pilot = if let Some((directory, bind)) = pilot_bind {
        let snapshot = inputs.reload_trust_staged(clock.now())?.registry;
        ensure!(
            snapshot.digest() == loaded.trust.registry.digest(),
            "pilot Registry changed during startup"
        );
        let registry =
            Arc::try_unwrap(snapshot).map_err(|_| anyhow::anyhow!("shared startup Registry"))?;
        eprintln!(
            "tatarus-extproc-server: isolated engineering pilot shares Token Service authority"
        );
        Some(
            Box::pin(pilot::Pilot::start(
                directory,
                bind,
                &config.issuer,
                roots,
                registry,
                wal_profile,
            ))
            .await?,
        )
    } else {
        None
    };
    let key_client = args.refresh_working_certificates.then(|| {
        TokenServiceClient::new(
            Client::new(exchange_identity.clone()),
            token_service_address.clone(),
            token_service.clone(),
        )
    });
    if let Some(client) = &key_client {
        loaded.trust.working_certificates =
            fetch_working_certificates(client, &loaded.trust.roots, &token_service, clock.as_ref())
                .await
                .context("initial working-certificate refresh")?;
    }
    // The revocation replica starts unverified, so every call is refused
    // until the feed has verified a heartbeat for its head.
    let replica = Arc::new(Mutex::new(
        inputs
            .revocation_replica_with_budget(
                &args.revocation_cluster,
                read_public_key(&args.revocation_entry_key).context("--revocation-entry-key")?,
                read_public_key(&args.revocation_freshness_key)
                    .context("--revocation-freshness-key")?,
                revocation_journal_budget,
            )
            .context("revocation replica")?,
    ));

    eprintln!(
        "tatarus-extproc-server: registry version {}, policy bundle version {}",
        loaded.trust.registry.version(),
        inputs.policy_version().map_or(0, |version| version.0),
    );
    let (signer, audit_key) = args
        .node_key
        .load(&args.node_chain, &loaded.trust.roots, clock.now())
        .context("node audit key")?;
    let signer = signer.with_profile(wal_profile);
    check_node_identity(&signer, &identity.current()).context("node audit key")?;
    let node = signer.subject().clone();
    // Validate local outcome storage before starting background network tasks.
    let journal = OutcomeJournal::open(
        &journal_dir,
        signer.writer().clone(),
        loaded.trust.roots.clone(),
    )
    .context("signed outcome journal")?;

    // Without this the identity would be read once and served until it
    // expired, whatever was renewed on disk.
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let client = Client::new(identity.clone());

    let distribution = DistributionClient::new(client.clone(), authority, authority_id);
    let feed = {
        let replica = replica.clone();
        tokio::spawn(async move {
            follow(&distribution, &replica, report_feed()).await;
        })
    };

    let inventory = MtlsInventory::new(
        client.clone(),
        tokio::runtime::Handle::current(),
        inventory_deadline,
    );
    let wal = WalClient::with_deadline(
        replication,
        Arc::new(MtlsTransport::new(client.clone())),
        Duration::from_millis(args.wal_deadline_ms),
    );
    let wal = match (args.wal_access_version, args.wal_access_sha256.as_deref()) {
        (Some(version), Some(hex)) => {
            let digest = Sha256Digest::from_hex(hex).context("--wal-access-sha256")?;
            wal.require_access_document(version, digest)
        }
        (None, None) if args.wal_replicas.len() == 1 => wal,
        (None, None) => bail!(
            "--wal-access-version and --wal-access-sha256 are required when more than one \
             write-ahead log replica is configured"
        ),
        _ => bail!("--wal-access-version and --wal-access-sha256 must be set together"),
    };
    let recorder = DispatchRecorder::new(
        wal.clone(),
        signer,
        clock.clone(),
        RecorderConfig::default(),
    )
    .with_outcome_journal(journal.clone());

    let mut engine = DecisionEngine::new(loaded.policy, BudgetLedger::new(BudgetPolicy::default()));
    // Token exchange presents the Envoy client certificate when one was
    // configured, and this server's certificate otherwise. Envoy's upstream
    // connection has to present that same certificate.
    let mut exchange = TokenServiceExchange::new(
        exchange_identity.clone(),
        token_service_address,
        token_service.clone(),
        tokio::runtime::Handle::current(),
        exchange_deadline,
        clock.clone(),
    );
    if write_authority.is_some() {
        exchange = exchange.with_reversible_writes(true);
    }
    let channel = if let Some(service) = &mut pilot {
        tokio::select! {
            biased;
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = hangup.recv() => bail!("pilot requires a fresh start on SIGHUP"),
            channel = service.receive() => Some(channel?),
        }
    } else {
        None
    };
    let mut admission = None;
    if let Some(path) = args.annotation_task.as_ref() {
        let read_key = |name: &str| -> Result<tatarus_crypto::PublicKey> {
            let bytes = tatarus_extproc_server::files::read_private(&path.join(name), 16_384)?;
            Ok(tatarus_crypto::PublicKey::from_spki_der(&bytes)?)
        };
        let task = Arc::new(tatarus_token_service::annotation::AnnotationGrant::verify(
            &tatarus_extproc_server::files::read_private(&path.join("task.dsse"), 16_384)?,
            [
                read_key("workflow.der")?,
                read_key("entitlement.der")?,
                read_key("sender.der")?,
            ],
            clock.now(),
        )?);
        if let Some(directory) = args.annotation_authority.as_ref() {
            let rp = tatarus_approval::RelyingParty::new(
                args.approval_origin
                    .as_deref()
                    .context("--approval-origin")?,
                args.approval_rp_id.as_deref().context("--approval-rp-id")?,
            )?;
            let checked = Arc::new(AnnotationAdmission::load(
                directory,
                task.clone(),
                &rp,
                &loaded.trust.registry,
                *exchange_identity.current().certificate_thumbprint(),
                clock.now(),
            )?);
            admission = Some((checked.clone(), rp, directory));
            engine = engine.with_record_check(checked);
        }
        exchange = exchange.with_annotation(task);
    }
    if let Some(dir) = args.grant_counter_dir.as_ref() {
        engine = engine.with_grant_counter(Arc::new(GrantJournal::new(dir)));
    } else if let Some(pg_path) = args.grant_counter_postgres.as_ref() {
        let pg_config = PostgresGrantCounterConfig::load(pg_path)
            .map_err(|err| anyhow::anyhow!("{err}"))
            .context("--grant-counter-postgres")?;
        let pg_counter = PostgresGrantCounter::connect(
            &pg_config,
            identity.clone(),
            tokio::runtime::Handle::current(),
            clock.clone(),
        )
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("--grant-counter-postgres")?;
        engine = engine.with_grant_counter(Arc::new(pg_counter));
    }
    let inventory = Arc::new(inventory);
    let mut parts = RuntimeParts {
        node,
        listen_addr: args.listen,
        pilot_deadline: None,
        max_in_flight: args.max_in_flight,
        node_key: args.node_key,
        node_chain: args.node_chain,
        envoys,
        envoy_client: (!Arc::ptr_eq(&identity, &exchange_identity)).then_some(exchange_identity),
        identity,
        token_service,
        key_client,
        trust_domain,
        hangup,
        inputs,
        clock: clock.clone(),
        journal,
        recorder,
        wal,
        terminate,
        interrupt,
        feed,
        identity_reloader,
        spool: None,
        spool_recorder: None,
        write_authority,
    };
    if let Some(path) = args.security_adapters.clone() {
        let node_id = parts.node.clone();
        let pod = parts.identity.current().pod_uid().cloned();
        let adapters = SecurityAdapters::load(
            &path,
            &loaded.trust.registry,
            parts.identity.clone(),
            tatarus_audit_ledger::NodeInstanceId::new(node_id, pod),
            audit_key,
            parts.clock.clone(),
        )
        .context("--security-adapters")?;
        let (exchange, advisor, relationship, spool, stream) = adapters
            .wrap_exchange(exchange, parts.clock.clone())
            .context("--security-adapters")?;
        if admission.is_none() {
            engine = engine.with_record_check(Arc::new(RelationshipRecordCheck::new()));
        }
        let deployment = Deployment::new(
            config,
            loaded.trust,
            engine,
            replica,
            parts.recorder.clone(),
            exchange,
            inventory,
            parts.clock.clone(),
            tokio::runtime::Handle::current(),
        )
        .context("deployment")?;
        let deployment = if let Some(directory) = &args.accounting_dir {
            deployment
                .with_local_accounting(directory, args.initialize_accounting)
                .context("durable accounting")?
        } else {
            deployment
        };
        let deployment = attach_gates(deployment, advisor, relationship, &spool, stream)
            .context("security adapters")?;
        if let Some((checked, _, _)) = &admission {
            ensure!(
                deployment.install_task_grant(checked.grant().clone()),
                "annotation grant expired or conflicted during startup"
            );
        }
        parts.spool_recorder = Some(spool.recorder());
        parts.spool = Some(spool);
        eprintln!(
            "tatarus-extproc-server: security adapters armed (OPA advisor, relationship gate, \
             receipt spool, vault broker)"
        );
        let deployment = Arc::new(deployment);
        if let Some(service) = pilot {
            let (admission, rp, authority) = admission.context("missing pilot authority")?;
            return Box::pin(service.serve(
                deployment,
                parts,
                channel.context("missing pilot channel")?,
                admission,
                rp,
                authority,
            ))
            .await;
        }
        return finish(deployment, parts).await;
    }
    eprintln!(
        "tatarus-extproc-server: evaluation adapters: Gate 5, the OPA advisor, the receipt spool \
         and the vault broker are not armed"
    );
    let mut deployment = Deployment::new(
        config,
        loaded.trust,
        engine,
        replica,
        parts.recorder.clone(),
        exchange,
        inventory,
        parts.clock.clone(),
        tokio::runtime::Handle::current(),
    )
    .context("deployment")?;
    if let Some(directory) = &args.accounting_dir {
        deployment = deployment
            .with_local_accounting(directory, args.initialize_accounting)
            .context("durable accounting")?;
    }
    if args.test_environment_publication_check {
        deployment = deployment
            .with_test_environment_publication_check(|observation| {
                use std::io::Write;
                // Logging failure withholds evidence, never the original verdict.
                let _logged = writeln!(
                    std::io::stderr().lock(),
                    "TATARUS_PUBLICATION_V1 {observation}"
                );
            })
            .context("publication check requires evaluation custody")?;
    }
    finish(Arc::new(deployment), parts).await
}

struct WriteAuthoritySpec {
    listen: SocketAddr,
    config: WriteAuthorityConfig,
}

struct RuntimeParts {
    node: tatarus_core::SpiffeId,
    listen_addr: std::net::SocketAddr,
    pilot_deadline: Option<tokio::time::Instant>,
    max_in_flight: usize,
    node_key: NodeKeyArgs,
    node_chain: PathBuf,
    envoys: BTreeSet<tatarus_core::SpiffeId>,
    identity: Arc<tatarus_net::IdentitySource>,
    envoy_client: Option<Arc<IdentitySource>>,
    token_service: SpiffeId,
    key_client: Option<TokenServiceClient>,
    trust_domain: tatarus_core::TrustDomain,
    hangup: Signal,
    inputs: tatarus_extproc_server::files::Inputs,
    clock: Arc<dyn tatarus_core::Clock>,
    journal: Arc<tatarus_wal::outbox::OutcomeJournal>,
    recorder: tatarus_dispatch_record::DispatchRecorder,
    wal: tatarus_wal::WalClient,
    terminate: Signal,
    interrupt: Signal,
    feed: tokio::task::JoinHandle<()>,
    identity_reloader: tokio::task::JoinHandle<()>,
    spool: Option<tatarus_receipt_spool::Spool>,
    spool_recorder: Option<tatarus_receipt_spool::Recorder>,
    write_authority: Option<WriteAuthoritySpec>,
}

async fn finish<X>(deployment: Arc<Deployment<X>>, parts: RuntimeParts) -> Result<()>
where
    X: tatarus_extproc_server::deployment::ExchangeSource + 'static,
{
    let RuntimeParts {
        node,
        listen_addr,
        pilot_deadline,
        max_in_flight,
        node_key,
        node_chain,
        envoys,
        identity,
        envoy_client,
        token_service,
        key_client,
        trust_domain,
        mut hangup,
        inputs,
        clock,
        journal,
        recorder,
        wal,
        terminate,
        interrupt,
        feed,
        identity_reloader,
        spool,
        spool_recorder,
        write_authority,
    } = parts;
    let server = ProcessingServer::new(
        deployment.clone(),
        ServerSettings {
            max_in_flight,
            ..ServerSettings::for_clients(envoys)
        },
    );
    let tls = server_config(
        identity.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain.clone()]),
            require_pod_uid: true,
        },
    )
    .context("server TLS")?;

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("listen on {listen_addr}"))?;
    eprintln!(
        "tatarus-extproc-server: serving on {} as node {node}",
        listener
            .local_addr()
            .map_or_else(|_| listen_addr.to_string(), |addr| addr.to_string())
    );

    let (write_stop, write_stopped) = tokio::sync::oneshot::channel::<()>();
    let write_task = if let Some(spec) = write_authority {
        let write_tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([trust_domain]),
                require_pod_uid: true,
            },
        )
        .context("write-authority server TLS")?;
        let write_listener = TcpListener::bind(spec.listen)
            .await
            .with_context(|| format!("write-authority listen on {}", spec.listen))?;
        let bound = write_listener
            .local_addr()
            .map_or_else(|_| spec.listen.to_string(), |addr| addr.to_string());
        eprintln!("tatarus-extproc-server: write-authority control plane listening on {bound}");
        let api = Arc::new(WriteAuthorityApi::new(
            deployment.clone(),
            identity.clone(),
            spec.config,
        ));
        Some(tokio::spawn(async move {
            let report = serve(
                write_listener,
                write_tls,
                ServerLimits::default(),
                move |request, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(request, &peer).await }
                },
                async move {
                    drop(write_stopped.await);
                },
            )
            .await;
            tracing::info!(
                connections_cut_off = report.connections_cut_off,
                "write-authority control plane stopped"
            );
        }))
    } else {
        None
    };

    let envoy_client_reloader = envoy_client
        .as_ref()
        .map(|client| client.spawn_reloader(IDENTITY_RELOAD_INTERVAL));
    let refresh_now = Arc::new(tokio::sync::Notify::new());
    let key_refresh = {
        let deployment = deployment.clone();
        let client = key_client.clone();
        let refresh_now = refresh_now.clone();
        async move {
            let Some(client) = client else {
                std::future::pending::<()>().await;
                return;
            };
            let mut failed = false;
            loop {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    () = refresh_now.notified() => {}
                }
                let Some(deadline) =
                    tokio::time::Instant::now().checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
                else {
                    eprintln!("tatarus-extproc-server: key refresh deadline overflowed");
                    failed = true;
                    continue;
                };
                let result = match client.keys(deadline).await {
                    Ok(keys) => deployment
                        .refresh_working_certificates(keys.certificates)
                        .map_err(anyhow::Error::from),
                    Err(error) => Err(error.into()),
                };
                if result.is_err() && !failed {
                    eprintln!(
                        "tatarus-extproc-server: key refresh failed; existing key expiry remains enforced"
                    );
                } else if result.is_ok() && failed {
                    eprintln!("tatarus-extproc-server: key refresh recovered");
                }
                failed = result.is_err();
            }
        }
    };
    let restart = Arc::new(tokio::sync::Notify::new());
    let reloads = {
        let restart = restart.clone();
        let clock = clock.clone();
        let reload_journal = journal.clone();
        let refresh_now = refresh_now.clone();
        async move {
            while hangup.recv().await.is_some() {
                if pilot_deadline.is_some() {
                    // The co-hosted issuer pins its startup Registry. Drain
                    // instead of replacing only the processor's snapshot.
                    restart.notify_one();
                    continue;
                }
                let result = async {
                    if let Some(client) = &key_client {
                        let mut trust = inputs.reload_trust_policy_staged(clock.now())?;
                        deployment.check_trust(&trust)?;
                        let version = trust.registry.version();
                        let next_roots = trust.roots.clone();
                        let deadline = tokio::time::Instant::now()
                            .checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
                            .context("working-certificate refresh deadline")?;
                        match client.keys(deadline).await {
                            Ok(response) => {
                                trust.working_certificates = verified_working_certificates(
                                    response.certificates,
                                    &trust.roots,
                                    &token_service,
                                    clock.now(),
                                )?;
                                deployment.replace_trust_persisted(
                                    trust,
                                    WorkingKeyPolicy::Supplied,
                                    &inputs,
                                )?;
                            }
                            Err(error) => {
                                deployment.replace_trust_persisted(
                                    trust,
                                    WorkingKeyPolicy::RetainVerified,
                                    &inputs,
                                )?;
                                eprintln!(
                                    "tatarus-extproc-server: live key refresh failed during \
                                     SIGHUP ({error:#}); installed Registry version {version} \
                                     retaining previously verified working certificates"
                                );
                                refresh_now.notify_one();
                            }
                        }
                        reload_journal.replace_roots(next_roots);
                        Ok::<_, anyhow::Error>(version)
                    } else {
                        let trust = inputs.reload_trust_staged(clock.now())?;
                        let version = trust.registry.version();
                        let next_roots = trust.roots.clone();
                        deployment.replace_trust_persisted(
                            trust,
                            WorkingKeyPolicy::Supplied,
                            &inputs,
                        )?;
                        reload_journal.replace_roots(next_roots);
                        Ok::<_, anyhow::Error>(version)
                    }
                }
                .await;
                match result {
                    Ok(version) => eprintln!(
                        "tatarus-extproc-server: trust reloaded, registry version {version}"
                    ),
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: trust not reloaded, the loaded trust stays in use: \
                         {error:#}"
                    ),
                }
                let roots = deployment.trust().roots.clone();
                match node_key
                    .load(&node_chain, &roots, clock.now())
                    .and_then(|(next_node, next_audit)| {
                        check_node_identity(&next_node, &identity.current())?;
                        Ok((next_node, next_audit))
                    })
                    .and_then(|(next_node, next_audit)| {
                        if let Some(spool_recorder) = &spool_recorder {
                            recorder.rotate_signer_with(next_node, || {
                                spool_recorder.rotate_signer(next_audit)
                            })?;
                            eprintln!(
                                "tatarus-extproc-server: node audit key rotation queued for the \
                                 receipt spool"
                            );
                        } else {
                            recorder.rotate_signer(next_node)?;
                        }
                        Ok(())
                    }) {
                    Ok(()) => {
                        eprintln!("tatarus-extproc-server: node audit key reloaded");
                    }
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: node audit key not reloaded, the loaded key stays \
                         in use: {error:#}"
                    ),
                }
                match identity.reload() {
                    Ok(()) => eprintln!("tatarus-extproc-server: identity reloaded"),
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: identity not reloaded, the loaded identity stays \
                         in use: {error}"
                    ),
                }
                if let Some(exchange_identity) = &envoy_client {
                    match exchange_identity.reload() {
                        Ok(()) => {
                            eprintln!("tatarus-extproc-server: envoy client identity reloaded")
                        }
                        Err(error) => eprintln!(
                            "tatarus-extproc-server: envoy client identity not reloaded, the loaded \
                             identity stays in use: {error}"
                        ),
                    }
                }
            }
        }
    };
    // Start at once on restart. Recovery can outlive a caller but does not
    // own the connector or any means of repeating the business operation.
    let recovery_clock = clock.clone();
    let recovery = async move {
        // Reported when it changes: the count stays until an operator
        // archives the files, and the journal reports it again at start.
        let mut reported_undeliverable = 0usize;
        loop {
            match journal.recover(&wal, recovery_clock.now()).await {
                Ok(remaining) => {
                    if remaining > 0 {
                        tracing::warn!(remaining, "signed outcomes awaiting WAL quorum");
                    }
                    let undeliverable = journal.undeliverable();
                    if undeliverable != reported_undeliverable {
                        reported_undeliverable = undeliverable;
                        tracing::error!(
                            undeliverable,
                            "signed outcomes were set aside undelivered; resolve their operations"
                        );
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(error) => {
                    // Compaction failure already closed journal capacity so new
                    // admissions stop. Keep serving so active streams can finish
                    // Gate 8 and keep retrying WAL appends for in-memory outcomes.
                    tracing::error!(
                        %error,
                        "outcome journal compaction failed; admission stopped, continuing WAL retries"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    };
    let shutdown = async move {
        if let Some(deadline) = pilot_deadline {
            tokio::select! {
                () = stopped(terminate, interrupt) => {}
                () = restart.notified() => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        } else {
            stopped(terminate, interrupt).await;
        }
    };
    let report = tokio::select! {
        report = serve(
            listener,
            tls,
            ServerLimits::default(),
            server.handler(),
            shutdown,
        ) => report,
        () = reloads => bail!("the SIGHUP stream ended"),
        () = recovery => bail!("outcome journal recovery ended"),
        () = key_refresh => bail!("working-certificate refresh ended"),
    };
    write_stop.send(()).ok();
    if let Some(task) = write_task
        && let Err(error) = task.await
    {
        tracing::warn!(%error, "write-authority control plane task failed");
    }
    feed.abort();
    identity_reloader.abort();
    if let Some(task) = envoy_client_reloader {
        task.abort();
    }
    if let Some(spool) = spool {
        let shutdown = spool.shutdown(Duration::from_secs(5));
        if !shutdown.flushed {
            eprintln!(
                "tatarus-extproc-server: receipt spool stopped with {} undelivered at the shutdown deadline",
                shutdown.undelivered
            );
        }
    }
    eprintln!(
        "tatarus-extproc-server: stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

async fn fetch_working_certificates(
    client: &TokenServiceClient,
    roots: &tatarus_trust::TrustRoots,
    service: &SpiffeId,
    clock: &dyn Clock,
) -> Result<Vec<tatarus_crypto::dsse::Envelope>> {
    let deadline = tokio::time::Instant::now()
        .checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
        .context("working-certificate refresh deadline")?;
    let response = client.keys(deadline).await?;
    Ok(verified_working_certificates(
        response.certificates,
        roots,
        service,
        clock.now(),
    )?)
}

/// Prints what the revocation feed reports, once per change: a feed that
/// keeps failing the same way is reported once until it recovers.
fn report_feed() -> impl FnMut(FeedEvent) {
    let mut last_loss: Option<String> = None;
    move |event| match event {
        FeedEvent::Subscribed { sequence } => {
            last_loss = None;
            eprintln!("tatarus-extproc-server: revocation feed subscribed at sequence {sequence}");
        }
        FeedEvent::Fresh { sequence } => {
            eprintln!("tatarus-extproc-server: revocation replica fresh at sequence {sequence}");
        }
        FeedEvent::Lost { reason, proof_held } => {
            if last_loss.as_deref() != Some(reason.as_str()) {
                let proof = if proof_held {
                    "the held proof ages until the next heartbeat"
                } else {
                    "no proof is held, so every call is refused"
                };
                eprintln!("tatarus-extproc-server: revocation feed lost: {reason}; {proof}");
                last_loss = Some(reason);
            }
        }
    }
}

/// Builds the replication from `host:port=SPIFFE-ID` arguments.
fn replication(replicas: &[String], quorum: Option<usize>) -> Result<Replication> {
    let specs = replicas
        .iter()
        .map(|replica| {
            let (address, identity) = replica
                .split_once('=')
                .with_context(|| format!("--wal-replica {replica} is not host:port=SPIFFE-ID"))?;
            Ok(ReplicaSpec {
                address: parse_address(address)
                    .with_context(|| format!("--wal-replica {replica}"))?,
                identity: SpiffeId::parse(identity)
                    .with_context(|| format!("--wal-replica {replica}"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    match (specs.as_slice(), quorum) {
        ([single], None | Some(1)) => {
            eprintln!(
                "tatarus-extproc-server: the write-ahead log runs on one replica: a record lost \
                 with that disk is lost"
            );
            Ok(Replication::single(single.clone()))
        }
        _ => {
            let majority = specs
                .len()
                .checked_div(2)
                .and_then(|half| half.checked_add(1))
                .context("replica count")?;
            Ok(Replication::quorum(specs, quorum.unwrap_or(majority))
                .context("--wal-replica and --wal-quorum")?)
        }
    }
}

/// Parses `host:port`, where the host is a DNS name, an IPv4 address or an
/// IPv6 address in brackets.
fn parse_address(text: &str) -> Result<Address> {
    let (host, port) = text
        .rsplit_once(':')
        .with_context(|| format!("{text} is not host:port"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port
        .parse()
        .with_context(|| format!("{text} has no valid port"))?;
    Ok(Address::new(host, port)?)
}

/// Resolves on `SIGTERM` or `SIGINT`, through handlers installed at start.
async fn stopped(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}

#[cfg(test)]
mod write_counter_tests {
    use super::{Path, SocketAddr, check_write_counter};

    #[test]
    fn armed_write_authority_requires_one_durable_grant_counter() {
        let adapters = Some(Path::new("security.json"));
        let listen = Some(SocketAddr::from(([127, 0, 0, 1], 9444)));
        let dir = Some(Path::new("grants"));
        let pg = Some(Path::new("postgres.json"));
        let check = |local, remote| check_write_counter(adapters, listen, local, remote);

        assert!(check(None, None).is_err());
        assert!(check(dir, pg).is_err());
        assert!(check(Some(Path::new("")), None).is_err());
        assert!(check(dir, None).is_ok());
        assert!(check(None, pg).is_ok());
        assert!(check_write_counter(adapters, None, None, None).is_ok());
        assert!(check_write_counter(None, listen, None, None).is_ok());
    }
}

#[cfg(test)]
mod node_key_tests {
    use super::{NodeKeyArgs, Parser};

    #[derive(Parser)]
    struct Selection {
        #[command(flatten)]
        keys: NodeKeyArgs,
    }

    #[test]
    fn exactly_one_audit_key_source_is_required() {
        assert!(Selection::try_parse_from(["test"]).is_err());
        assert!(
            Selection::try_parse_from(["test", "--node-key", "a", "--node-pkcs11", "b"]).is_err()
        );
        for option in ["--node-key", "--node-pkcs11"] {
            assert!(Selection::try_parse_from(["test", option, "a"]).is_ok());
            assert!(Selection::try_parse_from(["test", option, "a", option, "b"]).is_err());
        }
    }
}
