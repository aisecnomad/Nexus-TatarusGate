//! The connector as a service, and the record store it fronts.
//!
//! `serve` runs the connector: a mutual-TLS listener for the gateway, the
//! OAuth resource server for the gateway's credentials, and a client of the
//! record store over its Unix socket. `backend` runs the record store itself
//! for the Release 1a path: a durable store that answers only a process of
//! the expected user that presents the backend credential. The two run as
//! different users so that the credential file is readable by the connector
//! alone, and nothing in the agent's or the proxy's network can reach the
//! socket. In that deployment the socket is `0660` under a group both users
//! are in (`backend --socket-group`); with one user it is `0600`.
//!
//! The credential file must be readable by its owner alone, like a private
//! key; a file that group or others can read is refused at start.
//!
//! The workload identity is re-read from its files every
//! [`IDENTITY_RELOAD_INTERVAL`] and on `SIGHUP`, so a renewed certificate is
//! presented without a restart. `SIGHUP` also makes `serve` reload the trust
//! roots, the entry catalog (and with it the set of gateways that may
//! present a credential) and the Token Service's working certificates, as
//! one unit. A rejected local policy retains the previous generation. With
//! live key refresh the signed policy takes effect before any network I/O.
//! A key outage cannot delay removing a forwarding gateway.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr"
)]

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tatarus_connector::uds::{
    BackendCredential, BackendServerOptions, UdsBackend, serve_backend_with_options,
};
use tatarus_connector::{
    Authorizer, Connector, DEFAULT_MAX_ARRIVAL_BYTES, DecisionVersions, MAX_ARRIVAL_BYTES_CEILING,
    MemoryBackend, Record, TokenTrust, verify_arrival_log,
};
use tatarus_core::{
    Clock, KeyCustody, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::{
    Address, Client, IdentityPaths, IdentitySource, PeerCredPolicy, ServerLimits, ServerTlsPolicy,
    SocketMode, UdsListener, serve, server_config,
};
use tatarus_token_api::{TokenServiceClient, verified_working_certificates};
use tatarus_token_service::entry_file::SignedEntryCatalog;
use tatarus_token_service::{MIN_ENTRY_REVIEWERS, OAuthResourceServer};
use tatarus_trust::TrustRoots;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

/// The largest file this service reads: a trust-roots document, an entry
/// catalog, a working-certificate set or a seed file. Each is a few kilobytes.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// How often the identity files are checked for a renewed certificate.
const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// How long one control-plane working-certificate fetch may take. Startup and
/// periodic refresh calls may establish a cold mutual-TLS connection to the
/// Token Service rather than sitting on an inline request's 250 ms budget.
const WORKING_CERTIFICATE_REFRESH_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the connector for the gateway.
    Serve(Box<ServeArgs>),
    /// Run the record store behind its Unix socket.
    Backend(BackendArgs),
    /// Create a new durable store and exit without opening a socket.
    InitStore {
        /// New directory under an existing private parent on persistent storage.
        #[arg(long)]
        state_dir: PathBuf,
        /// JSON array of records. An existing store is never replaced.
        #[arg(long)]
        seed: PathBuf,
    },
    /// Initialize a new durable record store, or verify an existing store,
    /// without opening a listener. Never reseeds an existing store.
    BackendInit(BackendInitArgs),
    /// Verify and export the backend store's hash-chained arrival ledger (`QL-15`).
    ExportArrivals(ExportArrivalsArgs),
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Check the first verified read with a different audience, scope, time
    /// and sender key. Emit one redacted observation under evaluation roots.
    #[arg(long)]
    test_environment_delegation_check: bool,
    /// Trusted directory with one independently authorized annotation and three public pins.
    /// Without it this pilot serves reads only.
    #[arg(long)]
    annotation_task: Option<PathBuf>,
    /// The address to accept the gateway on.
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    /// This workload's certificate chain, leaf first.
    #[arg(long)]
    certificate_chain: PathBuf,
    /// This workload's private key. Group and others must have no access.
    #[arg(long)]
    private_key: PathBuf,
    /// The trust bundle peers are verified against.
    #[arg(long)]
    trust_bundle: PathBuf,
    /// The trust domain callers must be in.
    #[arg(long)]
    trust_domain: String,
    /// The audience this connector accepts credentials for: its own resource
    /// URI in the entry catalog.
    #[arg(long)]
    resource: String,
    /// The Token Service's issuer URI.
    #[arg(long)]
    issuer: String,
    /// The Token Service's SPIFFE ID, which signs the working certificates.
    #[arg(long)]
    token_service: String,
    /// Optionally fetch current signing certificates from host:port over pinned
    /// mTLS before listening and every five seconds afterwards.
    #[arg(long)]
    token_service_address: Option<String>,
    /// The signed trust-roots document.
    #[arg(long)]
    trust_roots: PathBuf,
    /// The expected SHA-256 of the trust-roots document, 64 hex characters.
    #[arg(long)]
    trust_roots_sha256: String,
    /// The signed entry catalog, which names the forwarding gateways.
    #[arg(long)]
    entry_catalog: PathBuf,
    /// Operator-pinned decision versions as JSON, reloaded with the catalog.
    #[arg(long)]
    decision_versions: PathBuf,
    /// The Token Service's published working certificates: a JSON array of
    /// DSSE envelopes.
    #[arg(long)]
    working_certificates: PathBuf,
    /// The record store's Unix socket.
    #[arg(long)]
    backend_socket: PathBuf,
    /// The file that holds the backend credential. Readable by this user
    /// alone.
    #[arg(long)]
    backend_credential: PathBuf,
    /// The user the record store runs as. Defaults to this process's user.
    #[arg(long)]
    backend_uid: Option<u32>,
    /// How many spent credentials are remembered at once.
    #[arg(long, default_value_t = 65_536)]
    replay_capacity: usize,
    /// How long a backend call may take, in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    backend_timeout_ms: u64,
    /// Optional canonical JSON array of JWK public keys required to verify
    /// DSSE-signed `x-tatarus-operation-envelope` headers on writes (`#244`).
    #[arg(long)]
    operation_envelope_signers: Option<PathBuf>,
}

#[derive(clap::Args)]
struct BackendArgs {
    /// The Unix socket to listen on. Its directory must exist, belong to
    /// this user and be writable only by this user.
    #[arg(long)]
    socket: PathBuf,
    /// The file that holds the backend credential.
    #[arg(long)]
    credential: PathBuf,
    /// The user the connector runs as. Defaults to this process's user.
    #[arg(long)]
    connector_uid: Option<u32>,
    /// A group the connector's user is in. The socket is then `0660` and
    /// owned by that group, so a connector under another user can open it.
    /// Required when `--connector-uid` names another user. Without it the
    /// socket is `0600`.
    #[arg(long)]
    socket_group: Option<u32>,
    /// Private state directory for the records and their commit journal.
    #[arg(long)]
    state_dir: PathBuf,
    /// Initialize a new state directory from a JSON array of records.
    /// Omit on every subsequent start. Never overwrites an existing store.
    #[arg(long, conflicts_with = "bootstrap_seed")]
    seed: Option<PathBuf>,
    /// Initialize a new state directory from a JSON array of records on first
    /// start only while `--bootstrap-not-after` has not elapsed. Once the
    /// deadline passes, a missing store—even if its volume marker was also
    /// lost—fails closed instead of re-seeding.
    #[arg(long, conflicts_with = "seed", requires = "bootstrap_not_after")]
    bootstrap_seed: Option<PathBuf>,
    /// Exclusive Unix-millisecond deadline after which `--bootstrap-seed`
    /// refuses to initialize a missing store (required with `--bootstrap-seed`).
    /// Existing stores continue to reopen after this deadline.
    #[arg(long, requires = "bootstrap_seed", value_name = "UNIX_MS")]
    bootstrap_not_after: Option<i64>,
    /// Refuse any `GET /records/{id}` or `POST /records/{id}/notes` that omits
    /// verified `x-tatarus-arrival-attribution` metadata.
    #[arg(long)]
    require_attribution: bool,
    /// Maximum size of `<state_dir>/arrivals.v1.jsonl` in bytes (capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_ARRIVAL_BYTES)]
    max_arrival_bytes: u64,
}

#[derive(clap::Args)]
struct BackendInitArgs {
    /// Private state directory for the records and their commit journal.
    #[arg(long)]
    state_dir: PathBuf,
    /// Explicitly initialize a NEW state directory from a JSON array of
    /// records. Omit to verify an existing store. Never use an automatic
    /// seed-on-missing fallback: a lost volume must not reset spent approvals.
    #[arg(long)]
    seed: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ExportArrivalsArgs {
    /// Private backend state directory holding `arrivals.v1.jsonl`.
    #[arg(long)]
    state_dir: PathBuf,
    /// Verify the hash chain and print only an aggregate summary (no entry list).
    #[arg(long)]
    verify_only: bool,
    /// Maximum arrival log size accepted during verification (capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_ARRIVAL_BYTES)]
    max_arrival_bytes: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tatarus_connector::log::install().ok();
    match Args::parse().command {
        Command::Serve(args) => run_connector(*args).await,
        Command::Backend(args) => run_backend(args).await,
        Command::InitStore { state_dir, seed } => init_backend(&state_dir, Some(&seed)),
        Command::BackendInit(args) => init_backend(&args.state_dir, args.seed.as_deref()),
        Command::ExportArrivals(args) => export_arrivals(args),
    }
}

#[expect(
    clippy::print_stdout,
    reason = "export-arrivals writes verified JSON evidence to stdout"
)]
fn export_arrivals(args: ExportArrivalsArgs) -> Result<()> {
    ensure!(
        args.max_arrival_bytes > 0 && args.max_arrival_bytes <= MAX_ARRIVAL_BYTES_CEILING,
        "--max-arrival-bytes must be between 1 and {MAX_ARRIVAL_BYTES_CEILING}"
    );
    let owner = PeerCredPolicy::current_process()?.uid;
    let entries = verify_arrival_log(&args.state_dir, owner, args.max_arrival_bytes)
        .with_context(|| format!("verify arrival ledger in {}", args.state_dir.display()))?;
    if args.verify_only {
        let reads = entries
            .iter()
            .filter(|e| e.record.kind == tatarus_connector::ArrivalKind::Read)
            .count();
        let annotations = entries
            .iter()
            .filter(|e| e.record.kind == tatarus_connector::ArrivalKind::Annotation)
            .count();
        let refused = entries
            .iter()
            .filter(|e| e.record.kind == tatarus_connector::ArrivalKind::Refused)
            .count();
        let head = entries.last().map(|e| e.entry_sha256.to_hex());
        let summary = serde_json::json!({
            "schema": "tatarusgate/backend-arrivals-summary/v1",
            "total": entries.len(),
            "reads": reads,
            "annotations": annotations,
            "refused": refused,
            "head_sha256": head,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&entries)?);
    }
    Ok(())
}

fn init_backend(directory: &Path, seed: Option<&Path>) -> Result<()> {
    let owner = PeerCredPolicy::current_process()?.uid;
    if let Some(file) = seed {
        // Release the bootstrap lock before checking the persisted snapshot.
        drop(open_backend(directory, Some(file), owner)?);
    }
    // A verification-only invocation must never recreate a lost volume.
    drop(open_backend(directory, None, owner)?);
    eprintln!("tatarus-connector: durable record store verified");
    Ok(())
}

/// The files `serve` can reload while it runs.
struct TrustFiles {
    test_environment_delegation_check: bool,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    entry_catalog: PathBuf,
    decision_versions: PathBuf,
    working_certificates: PathBuf,
}

impl TrustFiles {
    /// Loads the trust files and checks that the catalog still describes a
    /// deployment this connector can serve: it names this resource, and at
    /// least one gateway that could present a credential. The same checks
    /// run at start and at every reload, so a catalog that would leave the
    /// connector unreachable is refused and the loaded one stays.
    fn load(
        &self,
        trust_domain: &TrustDomain,
        resource: &ResourceUri,
        token_service: &SpiffeId,
        now: tatarus_core::UnixMillis,
    ) -> Result<TokenTrust> {
        let mut trust = self.load_policy(trust_domain, resource, now)?;
        let certificates_bytes = read_bounded(&self.working_certificates)?;
        let working_certificates: Vec<Envelope> =
            serde_json::from_slice(&certificates_bytes).context("working certificates")?;
        let verified = tatarus_token_api::verified_working_certificates(
            working_certificates,
            &trust.roots,
            token_service,
            now,
        )
        .context("working certificates")?;
        trust.working_certificates = verified;
        Ok(trust)
    }

    /// Load just the local policy. A live-key reload installs this generation
    /// with the still-valid subset of the current keys, even when the Token
    /// Service is unavailable. An empty set cannot verify any credential.
    fn load_policy(
        &self,
        trust_domain: &TrustDomain,
        resource: &ResourceUri,
        now: tatarus_core::UnixMillis,
    ) -> Result<TokenTrust> {
        let roots_bytes = read_bounded(&self.trust_roots)?;
        let roots =
            TrustRoots::load(&roots_bytes, &self.trust_roots_sha256).context("trust roots")?;
        ensure!(
            !self.test_environment_delegation_check || roots.custody() == KeyCustody::Evaluation,
            "--test-environment-delegation-check requires evaluation trust roots"
        );
        ensure!(
            roots.trust_domain() == trust_domain,
            "the trust roots belong to {}, not --trust-domain {trust_domain}",
            roots.trust_domain()
        );
        let catalog_bytes = read_bounded(&self.entry_catalog)?;
        let catalog =
            SignedEntryCatalog::load_from_bytes(&catalog_bytes, &roots, MIN_ENTRY_REVIEWERS, now)
                .context("entry catalog")?;
        let versions: DecisionVersions = tatarus_canon::parse_as(
            &read_bounded(&self.decision_versions)?,
            &tatarus_canon::Limits::DEFAULT,
        )
        .context("decision versions")?;
        ensure!(versions.is_valid(), "missing or invalid decision versions");
        ensure!(
            catalog.spiffe_by_uri(resource).is_some(),
            "the entry catalog has no backend at {resource}"
        );
        ensure!(
            !catalog.forwarding_gateways().is_empty(),
            "the entry catalog names no forwarding gateway: no credential could reach this connector"
        );
        Ok(TokenTrust::new(roots, Vec::new(), &catalog, versions))
    }
}

async fn run_connector(args: ServeArgs) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let trust_domain = TrustDomain::parse(&args.trust_domain).context("--trust-domain")?;
    let resource = ResourceUri::parse(&args.resource).context("--resource")?;
    let issuer = ResourceUri::parse(&args.issuer).context("--issuer")?;
    let token_service = SpiffeId::parse(&args.token_service).context("--token-service")?;
    let files = TrustFiles {
        test_environment_delegation_check: args.test_environment_delegation_check,
        trust_roots: args.trust_roots,
        trust_roots_sha256: Sha256Digest::from_hex(&args.trust_roots_sha256)
            .context("--trust-roots-sha256")?,
        entry_catalog: args.entry_catalog,
        decision_versions: args.decision_versions,
        working_certificates: args.working_certificates,
    };
    let mut trust = if args.token_service_address.is_some() {
        files.load_policy(&trust_domain, &resource, clock.now())?
    } else {
        files.load(&trust_domain, &resource, &token_service, clock.now())?
    };

    let identity = IdentitySource::from_files(
        IdentityPaths {
            certificate_chain: args.certificate_chain,
            private_key: args.private_key,
            trust_bundle: args.trust_bundle,
        },
        clock.clone(),
    )
    .context("workload identity")?;
    let key_client = args
        .token_service_address
        .as_deref()
        .map(|address| {
            ensure!(
                !address.contains('@'),
                "token service address must not contain user information"
            );
            let authority: http::uri::Authority =
                address.parse().context("--token-service-address")?;
            let port = authority
                .port_u16()
                .context("token service address requires a port")?;
            let host = authority.host();
            let host = host
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .unwrap_or(host);
            let address = Address::new(host, port).context("token service address")?;
            Ok::<_, anyhow::Error>(TokenServiceClient::new(
                Client::new(identity.clone()),
                address,
                token_service.clone(),
            ))
        })
        .transpose()?;
    if let Some(client) = &key_client {
        trust.working_certificates =
            fetch_working_certificates(client, &trust.roots, &token_service, clock.as_ref())
                .await
                .context("initial working-certificate refresh")?;
    }
    // Without this the identity would be read once and served until it
    // expired, whatever was renewed on disk.
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let tls = server_config(
        identity.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain.clone()]),
            require_pod_uid: true,
        },
    )
    .context("server TLS")?;

    let credential = read_credential(&args.backend_credential)?;
    let backend_policy = PeerCredPolicy {
        uid: match args.backend_uid {
            Some(uid) => uid,
            None => PeerCredPolicy::current_process()?.uid,
        },
        gid: None,
    };
    let backend = UdsBackend::new(args.backend_socket, backend_policy, credential)
        .with_timeout(Duration::from_millis(args.backend_timeout_ms));

    // The gateways that may present a credential come from `trust`, which a
    // reload replaces as one unit with the roots and working certificates.
    let authorizer = Authorizer::new(
        OAuthResourceServer::new(resource.clone(), issuer, token_service.clone()),
        trust,
    )
    .with_replay_capacity(args.replay_capacity);
    let authorizer = if args.test_environment_delegation_check {
        authorizer
            .with_test_environment_delegation_check(token_service.clone(), |observation| {
                // A missing observation leaves the diagnostic inconclusive.
                // A broken log reader must never affect a request's verdict.
                let _logged = writeln!(
                    std::io::stderr().lock(),
                    "TATARUS_DELEGATION_V1 {observation}"
                );
            })
            .context("delegation check requires evaluation custody")?
    } else {
        authorizer
    };
    let mut connector = Connector::new(authorizer, Arc::new(backend), clock.clone())
        .context("connector")?
        .with_annotation_task(
            args.annotation_task
                .as_deref()
                .map(|dir| {
                    tatarus_token_service::annotation::AnnotationGrant::load(dir, clock.now())
                })
                .transpose()?
                .map(Arc::new),
        );
    if let Some(signers_path) = args.operation_envelope_signers.as_deref() {
        let signers = load_operation_envelope_signers(signers_path)
            .context("--operation-envelope-signers")?;
        connector = connector
            .with_commit_guard(Arc::new(tatarus_connector::CommitGuard::new(signers, true)));
    }
    let connector = Arc::new(connector);

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listen on {}", args.listen))?;
    eprintln!(
        "tatarus-connector: serving {} on {}",
        args.resource,
        listener.local_addr().unwrap_or(args.listen)
    );

    let handler = {
        let connector = connector.clone();
        move |request, peer: Arc<tatarus_net::PeerIdentity>| {
            let connector = connector.clone();
            async move { connector.handle(request, &peer).await }
        }
    };
    let refresh_requested = tokio::sync::Notify::new();
    let key_refresh = {
        let refresh_requested = &refresh_requested;
        let connector = connector.clone();
        let clock = clock.clone();
        let client = key_client.clone();
        let service = token_service.clone();
        async move {
            let Some(client) = client else {
                std::future::pending::<()>().await;
                return;
            };
            let mut failed = false;
            loop {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    () = refresh_requested.notified() => {}
                }
                let Some(deadline) =
                    tokio::time::Instant::now().checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
                else {
                    eprintln!("tatarus-connector: key refresh deadline overflowed");
                    failed = true;
                    continue;
                };
                let result = match client.keys(deadline).await {
                    Ok(keys) => connector
                        .authorizer()
                        .refresh_working_certificates(keys.certificates, &service, clock.now())
                        .map_err(anyhow::Error::from),
                    Err(error) => Err(error.into()),
                };
                if result.is_err() && !failed {
                    eprintln!(
                        "tatarus-connector: key refresh failed; existing key expiry remains enforced"
                    );
                } else if result.is_ok() && failed {
                    eprintln!("tatarus-connector: key refresh recovered");
                }
                failed = result.is_err();
            }
        }
    };
    let reloads = {
        let refresh_requested = &refresh_requested;
        let connector = connector.clone();
        let clock = clock.clone();
        async move {
            let mut hangup = match signal(SignalKind::hangup()) {
                Ok(hangup) => hangup,
                Err(error) => {
                    eprintln!("tatarus-connector: SIGHUP is not available: {error}");
                    std::future::pending::<()>().await;
                    return;
                }
            };
            while hangup.recv().await.is_some() {
                let result = if key_client.is_some() {
                    files.load_policy(&trust_domain, &resource, clock.now())
                } else {
                    files.load(&trust_domain, &resource, &token_service, clock.now())
                };
                match result {
                    Ok(trust) => {
                        let gateways = trust.forwarding_gateways.len();
                        let applied = if key_client.is_some() {
                            connector
                                .authorizer()
                                .try_replace_trust_retaining_verified_keys(
                                    trust,
                                    &token_service,
                                    clock.now(),
                                )
                                .map(Some)
                        } else {
                            connector
                                .authorizer()
                                .try_replace_trust(trust)
                                .map(|()| None)
                        };
                        match applied {
                            Ok(Some(retained)) => {
                                if retained == 0 {
                                    eprintln!(
                                        "tatarus-connector: no signing keys survived trust reload, refusing credentials until refresh"
                                    );
                                }
                                refresh_requested.notify_one();
                                eprintln!(
                                    "tatarus-connector: trust reloaded, {gateways} forwarding gateway(s)"
                                );
                            }
                            Ok(None) => {
                                eprintln!(
                                    "tatarus-connector: trust reloaded, {gateways} forwarding gateway(s)"
                                );
                            }
                            Err(error) => eprintln!(
                                "tatarus-connector: trust reload refused, the loaded trust stays in use: {error}"
                            ),
                        }
                    }
                    Err(error) => eprintln!(
                        "tatarus-connector: trust not reloaded, the loaded trust stays in use: {error:#}"
                    ),
                }
                match identity.reload() {
                    Ok(()) => eprintln!("tatarus-connector: identity reloaded"),
                    Err(error) => eprintln!(
                        "tatarus-connector: identity not reloaded, the loaded identity stays in use: {error}"
                    ),
                }
            }
        }
    };
    let report = tokio::select! {
        report = serve(listener, tls, ServerLimits::default(), handler, terminate()) => report,
        () = reloads => bail!("the reload task ended"),
        () = key_refresh => bail!("working-certificate refresh ended"),
    };
    identity_reloader.abort();
    eprintln!(
        "tatarus-connector: stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

async fn fetch_working_certificates(
    client: &TokenServiceClient,
    roots: &TrustRoots,
    service: &SpiffeId,
    clock: &dyn Clock,
) -> Result<Vec<Envelope>> {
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

async fn run_backend(args: BackendArgs) -> Result<()> {
    ensure!(
        args.max_arrival_bytes > 0 && args.max_arrival_bytes <= MAX_ARRIVAL_BYTES_CEILING,
        "--max-arrival-bytes must be between 1 and {MAX_ARRIVAL_BYTES_CEILING}"
    );
    let credential = Arc::new(read_credential(&args.credential)?);
    let own_uid = PeerCredPolicy::current_process()?.uid;
    let connector_uid = args.connector_uid.unwrap_or(own_uid);
    let policy = PeerCredPolicy {
        uid: connector_uid,
        gid: None,
    };
    // A connector under another user cannot open a 0600 socket, however the
    // peer check is set; refusing here is better than a connector that fails
    // on its first call.
    ensure!(
        connector_uid == own_uid || args.socket_group.is_some(),
        "--connector-uid names another user; pass --socket-group with a group that user is in"
    );
    let mode = match args.socket_group {
        Some(_) => SocketMode::OwnerAndGroup,
        None => SocketMode::OwnerOnly,
    };
    // Validate the socket directory before a first start initializes the store.
    check_socket_directory(&args.socket, own_uid)?;
    let store = Arc::new(open_backend_with_bootstrap_bounded(
        &args.state_dir,
        args.seed.as_deref(),
        args.bootstrap_seed.as_deref(),
        args.bootstrap_not_after,
        own_uid,
        &SystemClock,
        args.max_arrival_bytes,
    )?);
    let listener = UdsListener::bind(&args.socket, mode)
        .with_context(|| format!("bind {}", args.socket.display()))?;
    if let Some(group) = args.socket_group {
        // The socket was just installed under the directory's bind lock, in
        // a directory only this user may write, so the path still names it.
        std::os::unix::fs::chown(&args.socket, None, Some(group))
            .with_context(|| format!("set the group of {} to {group}", args.socket.display()))?;
    }
    eprintln!(
        "tatarus-connector: record store on {}",
        args.socket.display()
    );
    let report = serve_backend_with_options(
        listener,
        policy,
        ServerLimits::default(),
        store,
        credential,
        BackendServerOptions {
            require_attribution: args.require_attribution,
        },
        terminate(),
    )
    .await
    .context("record store")?;
    eprintln!(
        "tatarus-connector: record store stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

/// Opens the durable backend store, enforcing the `--bootstrap-not-after`
/// provisioning window and writing the `.bootstrap-started` marker only after
/// the seed has been validated and the store successfully initialized (Finding 3,
/// Low #12).
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "unit tests exercise default arrival bound")
)]
fn open_backend_with_bootstrap(
    state_dir: &Path,
    seed: Option<&Path>,
    bootstrap_seed: Option<&Path>,
    bootstrap_not_after: Option<i64>,
    owner: u32,
    clock: &dyn Clock,
) -> Result<MemoryBackend> {
    open_backend_with_bootstrap_bounded(
        state_dir,
        seed,
        bootstrap_seed,
        bootstrap_not_after,
        owner,
        clock,
        DEFAULT_MAX_ARRIVAL_BYTES,
    )
}

fn open_backend_with_bootstrap_bounded(
    state_dir: &Path,
    seed: Option<&Path>,
    bootstrap_seed: Option<&Path>,
    bootstrap_not_after: Option<i64>,
    owner: u32,
    clock: &dyn Clock,
    max_arrival_bytes: u64,
) -> Result<MemoryBackend> {
    let Some(bootstrap_path) = bootstrap_seed else {
        return open_backend_bounded(state_dir, seed, owner, max_arrival_bytes);
    };
    let deadline_ms = bootstrap_not_after
        .context("--bootstrap-not-after <unix-ms> is required with --bootstrap-seed")?;
    ensure!(
        deadline_ms > 0,
        "--bootstrap-not-after must be a positive Unix millisecond timestamp"
    );
    let not_after = tatarus_core::UnixMillis(deadline_ms);
    let dir_name = state_dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("backend state_dir must name a directory")?;
    let parent = state_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let marker = parent.join(format!("{dir_name}.bootstrap-started"));

    if let Ok(meta) = fs::symlink_metadata(&marker) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "invalid bootstrap marker for backend at {}",
            marker.display()
        );
    }
    match fs::symlink_metadata(state_dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "invalid bootstrap path for backend at {}",
                state_dir.display()
            );
            let store = open_backend_bounded(state_dir, None, owner, max_arrival_bytes)?;
            if fs::symlink_metadata(&marker).is_err() {
                record_bootstrap_marker(&marker, parent)?;
            }
            return Ok(store);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("inspect {}", state_dir.display())),
    }

    if fs::symlink_metadata(&marker).is_ok() {
        bail!(
            "backend is missing after bootstrap started at {}; inspect the retained volume",
            state_dir.display()
        );
    }
    let now = clock.now();
    ensure!(
        now < not_after,
        "bootstrap window expired at {} (now {}); refusing to initialize missing backend store {}",
        not_after.0,
        now.0,
        state_dir.display()
    );
    // Validate the seed and initialize the store BEFORE recording the marker
    // so a bad seed never poisons retry (Low #12).
    let store = open_backend_bounded(state_dir, Some(bootstrap_path), owner, max_arrival_bytes)?;
    record_bootstrap_marker(&marker, parent)?;
    Ok(store)
}

fn record_bootstrap_marker(marker: &Path, parent: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    fs::DirBuilder::new()
        .mode(0o700)
        .create(marker)
        .with_context(|| format!("record bootstrap marker {}", marker.display()))?;
    File::open(marker)
        .with_context(|| format!("open {}", marker.display()))?
        .sync_all()
        .with_context(|| format!("sync {}", marker.display()))?;
    File::open(parent)
        .with_context(|| format!("open {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("sync {}", parent.display()))?;
    Ok(())
}

/// One implementation for bootstrap, verification and serving. In particular,
/// the verifier takes the same exclusive directory lock and checks the same
/// checksum and ownership rules as the running backend.
fn open_backend(state_dir: &Path, seed_file: Option<&Path>, owner: u32) -> Result<MemoryBackend> {
    open_backend_bounded(state_dir, seed_file, owner, DEFAULT_MAX_ARRIVAL_BYTES)
}

fn open_backend_bounded(
    state_dir: &Path,
    seed_file: Option<&Path>,
    owner: u32,
    max_arrival_bytes: u64,
) -> Result<MemoryBackend> {
    let seed = seed_file
        .map(|file| {
            serde_json::from_slice::<Vec<Record>>(&read_bounded(file)?).context("seed records")
        })
        .transpose()?;
    MemoryBackend::open_durable_with_max_arrival_bytes(
        state_dir,
        owner,
        seed,
        Arc::new(SystemClock),
        max_arrival_bytes,
    )
    .with_context(|| format!("open record store {}", state_dir.display()))
}

/// The backend creates, changes the group of and removes its socket by path.
/// The operator must also keep the parent hierarchy under trusted control.
fn check_socket_directory(socket: &Path, owner: u32) -> Result<()> {
    ensure!(socket.file_name().is_some(), "expected a socket file name");
    let directory = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(directory)
        .with_context(|| format!("inspect backend socket directory {}", directory.display()))?;
    ensure!(
        metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "backend socket directory {} must be a directory owned by UID {owner} \
         and writable only by its owner",
        directory.display()
    );
    Ok(())
}

/// Resolves on `SIGTERM` or `SIGINT`.
async fn terminate() {
    let mut term = match signal(SignalKind::terminate()) {
        Ok(term) => term,
        Err(error) => {
            eprintln!("tatarus-connector: SIGTERM is not available: {error}");
            std::future::pending::<()>().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Reads the backend credential from a file that its owner alone may read.
///
/// The permission check uses the metadata of the open handle, so it
/// describes the file that is then read and not whatever the path names a
/// moment later. A file that group or others can read has already exposed
/// the credential to them, so it is refused and the operator is told to
/// rotate it.
fn read_credential(path: &Path) -> Result<BackendCredential> {
    let (file, metadata) = open_regular(path)?;
    let own_uid = PeerCredPolicy::current_process()?.uid;
    ensure!(
        metadata.uid() == own_uid || metadata.uid() == 0,
        "{} is owned by UID {}, expected UID {own_uid} or 0",
        path.display(),
        metadata.uid()
    );
    ensure!(
        metadata.nlink() == 1,
        "{} has {} hard links; the backend credential must not have alternate directory entries",
        path.display(),
        metadata.nlink()
    );
    let mode = metadata.mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "{} has mode {mode:03o}; the backend credential must be readable by its owner alone \
         (chmod 0600), and a credential that others could read must be rotated",
        path.display()
    );
    let bytes = read_rest_zeroizing(file, path)?;
    let text = Zeroizing::new(
        std::str::from_utf8(&bytes)
            .context("the backend credential is not UTF-8")?
            .to_owned(),
    );
    BackendCredential::parse(&text).context("backend credential")
}

/// Reads a regular file of at most [`MAX_FILE_BYTES`].
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let (file, _) = open_regular(path)?;
    read_rest(file, path)
}

#[cfg(unix)]
const fn o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "mips",
            target_arch = "mips64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0o4000
    }
}

/// Opens `path` with `O_NONBLOCK` (following symlinks for Kubernetes `..data`
/// volume projections per `N7`) and checks, on the handle, that it is a
/// regular file of at most [`MAX_FILE_BYTES`].
fn open_regular(path: &Path) -> Result<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(o_nonblock());
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() <= MAX_FILE_BYTES,
        "{} is larger than {MAX_FILE_BYTES} bytes",
        path.display()
    );
    Ok((file, metadata))
}

/// Reads an opened file to its end, refusing one that grows past
/// [`MAX_FILE_BYTES`] while it is read.
fn read_rest(file: File, path: &Path) -> Result<Vec<u8>> {
    let mut contents = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(contents.len()).unwrap_or(u64::MAX) <= MAX_FILE_BYTES,
        "{} is larger than {MAX_FILE_BYTES} bytes",
        path.display()
    );
    Ok(contents)
}

/// Reads an opened secret file directly into a [`Zeroizing`] buffer so even
/// partial or oversized reads are zeroized on drop.
fn read_rest_zeroizing(file: File, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(contents.len()).unwrap_or(u64::MAX) <= MAX_FILE_BYTES,
        "{} is larger than {MAX_FILE_BYTES} bytes",
        path.display()
    );
    Ok(contents)
}

const MAX_OPERATION_ENVELOPE_SIGNERS: usize = 32;

fn load_operation_envelope_signers(path: &Path) -> Result<Vec<tatarus_crypto::PublicKey>> {
    let bytes = read_bounded(path)?;
    let signers: Vec<tatarus_crypto::PublicKey> =
        tatarus_canon::parse_as(&bytes, &tatarus_canon::Limits::DEFAULT)
            .context("operation envelope signers JSON")?;
    ensure!(
        !signers.is_empty(),
        "operation envelope signers list must not be empty"
    );
    ensure!(
        signers.len() <= MAX_OPERATION_ENVELOPE_SIGNERS,
        "operation envelope signers list exceeds maximum of {MAX_OPERATION_ENVELOPE_SIGNERS} keys"
    );
    let mut seen = BTreeSet::new();
    for key in &signers {
        ensure!(
            seen.insert(key.key_id()),
            "duplicate key ID {} in operation envelope signers",
            key.key_id()
        );
    }
    Ok(signers)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tatarus_core::{ManualClock, UnixMillis};

    #[tokio::test]
    async fn bootstrap_seed_enforces_deadline_post_validation_marker_and_reopen_after_deadline() {
        let tmp = tempfile::tempdir().unwrap();
        let owner = PeerCredPolicy::current_process().unwrap().uid;
        let state_dir = tmp.path().join("store");
        let marker = tmp.path().join("store.bootstrap-started");
        let bad_seed = tmp.path().join("bad.json");
        fs::write(&bad_seed, b"{not-json-array").unwrap();
        let good_seed = tmp.path().join("seed.json");
        fs::write(&good_seed, b"[]").unwrap();

        let now = UnixMillis(1_800_000_000_000);
        let deadline = 1_800_000_060_000_i64;
        let before = ManualClock::new(now);
        let at_deadline = ManualClock::new(UnixMillis(deadline));
        let after = ManualClock::new(UnixMillis(deadline + 1_000));

        // Missing --bootstrap-not-after is refused.
        assert!(
            open_backend_with_bootstrap(&state_dir, None, Some(&good_seed), None, owner, &before)
                .is_err()
        );

        // Bad seed fails WITHOUT creating the bootstrap marker so retry works (Low #12).
        assert!(
            open_backend_with_bootstrap(
                &state_dir,
                None,
                Some(&bad_seed),
                Some(deadline),
                owner,
                &before
            )
            .is_err()
        );
        assert!(
            !marker.exists(),
            "a failed seed must not leave a bootstrap marker blocking retries"
        );

        // Valid seed before deadline initializes store and writes marker.
        drop(
            open_backend_with_bootstrap(
                &state_dir,
                None,
                Some(&good_seed),
                Some(deadline),
                owner,
                &before,
            )
            .unwrap(),
        );
        assert!(state_dir.is_dir());
        assert!(marker.is_dir());

        // Existing store still reopens cleanly AFTER deadline.
        drop(
            open_backend_with_bootstrap(
                &state_dir,
                None,
                Some(&good_seed),
                Some(deadline),
                owner,
                &after,
            )
            .unwrap(),
        );

        // Missing store with marker present fails closed even before deadline.
        fs::remove_dir_all(&state_dir).unwrap();
        assert!(
            open_backend_with_bootstrap(
                &state_dir,
                None,
                Some(&good_seed),
                Some(deadline),
                owner,
                &before
            )
            .is_err()
        );

        // Missing store AND missing marker (volume loss) at/after deadline fails closed (Finding 3).
        fs::remove_dir(&marker).unwrap();
        assert!(
            open_backend_with_bootstrap(
                &state_dir,
                None,
                Some(&good_seed),
                Some(deadline),
                owner,
                &at_deadline
            )
            .is_err()
        );
        assert!(!state_dir.exists());
    }

    #[test]
    fn operation_envelope_signers_loader_validates_jwk_array_and_rejects_empty_or_duplicates() {
        use std::os::unix::fs::PermissionsExt;
        use tatarus_crypto::{SignatureAlgorithm, SigningKey};

        let dir = tempfile::tempdir().unwrap();
        let write_private = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        };

        let k1 = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let k2 = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();

        let empty_path = write_private("empty.json", b"[]");
        assert!(load_operation_envelope_signers(&empty_path).is_err());

        let dup_bytes =
            tatarus_canon::canonical_bytes_of(&vec![k1.public_key(), k1.public_key()]).unwrap();
        let dup_path = write_private("dup.json", &dup_bytes);
        assert!(load_operation_envelope_signers(&dup_path).is_err());

        let valid_bytes =
            tatarus_canon::canonical_bytes_of(&vec![k1.public_key(), k2.public_key()]).unwrap();
        let valid_path = write_private("valid.json", &valid_bytes);
        let loaded = load_operation_envelope_signers(&valid_path).unwrap();
        assert_eq!(loaded, vec![k1.public_key(), k2.public_key()]);
    }
}
