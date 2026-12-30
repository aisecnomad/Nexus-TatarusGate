//! The Approval Verifier as a service.
//!
//! `serve` runs the signing page on the relying-party origin, with the desk
//! either in another process (`--desk-address`, the deployment the
//! specification describes) or in this one (`--registry`, a single-process
//! deployment that co-locates the desk with the page; see the crate docs for
//! what that deviates from). `desk` runs the desk alone behind its mutual-TLS
//! API, for a Token Service host.
//!
//! `serve` also runs the enrolment desk when `--idp-bridge-key` names the key
//! that signs enrolment grants (`APR-017`): the enrolment page is served on the
//! origin, and `--enrolment-caller` identities open sessions through the desk
//! API on `--desk-listen`, with or without a local ticket desk. No identity
//! may be listed for enrolment and for intake or the ceremony: the start-up
//! refuses it, and the desk API serves such an identity in no role.
//!
//! The workload identity is re-read every [`IDENTITY_RELOAD_INTERVAL`] and on
//! `SIGHUP`, which also reloads the Registry in a local desk and in the
//! enrolment desk. A reload that fails keeps what is in use and says so on
//! stderr.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr"
)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use rustls::pki_types::pem::PemObject;
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::{
    DeskApi, DeskLimits, EnrolmentApi, EnrolmentDesk, EnrolmentLimits, LocalDesk, Notifier,
    OriginApp, OriginLimits, OriginTls, PostgresAuthenticatorCounter,
    PostgresAuthenticatorCounterConfig, RedactedLogNotifier, RemoteDesk, TicketDesk,
    WebhookNotifier, serve_origin,
};
use tatarus_core::{Clock, Sha256Digest, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::{PublicKey, Secret};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentityPaths, IdentitySource, ServerLimits,
    ServerTlsPolicy, serve, server_config,
};
use tatarus_registry::Registry;
use tatarus_trust::{TrustRoots, VersionGuard};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

/// The largest file this service reads.
const MAX_FILE_BYTES: u64 = 4 << 20;
/// How often the identity files are checked for a renewed certificate.
const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);
/// How long a call to a remote desk or a notice channel may take.
const REMOTE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the signing page on the relying-party origin.
    Serve(Box<ServeArgs>),
    /// Run the ticket desk alone behind its mutual-TLS API.
    Desk(Box<DeskArgs>),
}

#[derive(clap::Args)]
struct IdentityArgs {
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
    /// Require this exact workload SPIFFE ID at startup and across reloads.
    #[arg(long)]
    expected_identity: Option<String>,
}

#[derive(clap::Args)]
struct LocalDeskArgs {
    /// The signed Registry envelope. Starts a desk in this process.
    #[arg(long)]
    registry: Option<PathBuf>,
    /// The signed trust-roots document the Registry is verified against.
    #[arg(long, requires = "registry")]
    trust_roots: Option<PathBuf>,
    /// The expected SHA-256 of the trust-roots document, 64 hex characters.
    #[arg(long, requires = "registry")]
    trust_roots_sha256: Option<String>,
    /// The version-guard file that refuses a Registry rollback.
    #[arg(long, requires = "registry")]
    versions: Option<PathBuf>,
    /// The entry-code master secret: a file of 32 bytes or 64 hex characters,
    /// readable by this user alone.
    #[arg(long, requires = "registry")]
    code_master_secret: Option<PathBuf>,
    /// The address to serve the desk API on, for intake, ceremony and
    /// enrolment callers.
    #[arg(long)]
    desk_listen: Option<SocketAddr>,
    /// A SPIFFE ID that may register tickets. Repeatable.
    #[arg(long)]
    intake_caller: Vec<String>,
    /// A SPIFFE ID that may run the ceremony through the desk API. Repeatable.
    #[arg(long)]
    ceremony_caller: Vec<String>,
    /// The notice channel: `host:port` of a service that delivers notices.
    #[arg(long, requires = "notifier_spiffe_id")]
    notifier_address: Option<String>,
    /// The notice channel's SPIFFE ID.
    #[arg(long)]
    notifier_spiffe_id: Option<String>,
    /// The path notices are posted to on the notice channel.
    #[arg(long, default_value = "/v1/approval-notices")]
    notifier_path: String,
    /// How many tickets the desk holds at once.
    #[arg(long, default_value_t = 65_536)]
    max_tickets: usize,
    /// Private JSON configuration for a shared PostgreSQL WebAuthn
    /// authenticator counter (`tatarus_proof.advance_authenticator_counter`).
    #[arg(long, requires = "registry")]
    authenticator_counter_postgres: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ServeArgs {
    /// The address browsers reach the signing page on.
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    /// The relying-party origin, `https://host[:port]`.
    #[arg(long)]
    origin: String,
    /// The relying-party ID. Must equal the origin's host, which is the default.
    #[arg(long)]
    rp_id: Option<String>,
    /// The origin's certificate chain, as browsers verify it.
    #[arg(long)]
    origin_certificate_chain: PathBuf,
    /// The origin's private key. Group and others must have no access.
    #[arg(long)]
    origin_private_key: PathBuf,
    #[command(flatten)]
    identity: IdentityArgs,
    /// The desk's `host:port`, when the Token Service hosts it.
    #[arg(long, requires = "desk_spiffe_id", conflicts_with = "registry")]
    desk_address: Option<String>,
    /// The desk's SPIFFE ID.
    #[arg(long)]
    desk_spiffe_id: Option<String>,
    #[command(flatten)]
    local: LocalDeskArgs,
    /// How many browser connections are served at once.
    #[arg(long, default_value_t = 1024)]
    max_connections: usize,
    /// How many connections one remote address may hold.
    #[arg(long, default_value_t = 32)]
    max_connections_per_address: usize,
    /// The public key that signs enrolment grants: a PEM `PUBLIC KEY` or a
    /// JWK. Starts the enrolment desk; needs `--desk-listen`.
    #[arg(long, requires = "desk_listen")]
    idp_bridge_key: Option<PathBuf>,
    /// A SPIFFE ID that may open enrolment sessions with a signed grant.
    /// Repeatable. It may not also be an `--intake-caller` or a
    /// `--ceremony-caller`.
    #[arg(long)]
    enrolment_caller: Vec<String>,
    /// How many enrolment sessions are held at once.
    #[arg(long, default_value_t = 256)]
    max_enrolment_sessions: usize,
}

/// The enrolment desk and its API (`APR-017`).
struct Enrolment {
    desk: Arc<EnrolmentDesk>,
    api: Arc<EnrolmentApi>,
}

/// Reads the IdP-bridge public key: PEM `PUBLIC KEY` (SubjectPublicKeyInfo)
/// or a JWK document.
fn read_public_key(path: &Path) -> Result<PublicKey> {
    let bytes = read_trusted_public(path)?;
    if bytes.starts_with(b"-----BEGIN") {
        let spki = SubjectPublicKeyInfoDer::from_pem_slice(&bytes).map_err(|error| {
            anyhow::anyhow!("{}: not a PEM PUBLIC KEY: {error}", path.display())
        })?;
        return PublicKey::from_spki_der(&spki)
            .with_context(|| format!("{}: unsupported public key", path.display()));
    }
    serde_json::from_slice(&bytes)
        .with_context(|| format!("{}: neither PEM PUBLIC KEY nor JWK", path.display()))
}

/// The enrolment desk, when `--idp-bridge-key` is given. `registry` is the
/// local desk's Registry, loaded again for this desk, so that a re-enrolment
/// can name the credentials it replaces; without one the document says the
/// Registry was not checked.
fn enrolment_desk(
    args: &ServeArgs,
    rp: &RelyingParty,
    clock: &Arc<dyn Clock>,
    registry: Option<Registry>,
) -> Result<Option<Enrolment>> {
    let Some(key_path) = &args.idp_bridge_key else {
        ensure!(
            args.enrolment_caller.is_empty(),
            "--enrolment-caller needs --idp-bridge-key"
        );
        return Ok(None);
    };
    let bridge_key = read_public_key(key_path).context("--idp-bridge-key")?;
    let mut desk = EnrolmentDesk::new(
        rp.clone(),
        bridge_key,
        clock.clone(),
        EnrolmentLimits {
            max_open_sessions: args.max_enrolment_sessions,
            ..EnrolmentLimits::default()
        },
    );
    match registry {
        Some(registry) => desk = desk.with_registry(registry),
        None => eprintln!(
            "tatarus-approval-verifier: enrolment runs without a Registry; a re-enrolment cannot report the credentials it replaces"
        ),
    }
    let callers = spiffe_set(&args.enrolment_caller, "--enrolment-caller")?;
    ensure_roles_disjoint(
        &spiffe_set(&args.local.intake_caller, "--intake-caller")?,
        &spiffe_set(&args.local.ceremony_caller, "--ceremony-caller")?,
        &callers,
    )?;
    if callers.is_empty() {
        eprintln!(
            "tatarus-approval-verifier: no --enrolment-caller; nobody can open an enrolment session"
        );
    }
    let desk = Arc::new(desk);
    Ok(Some(Enrolment {
        api: Arc::new(EnrolmentApi::new(desk.clone(), callers)),
        desk,
    }))
}

/// What the desk API listener serves: the ticket desk's API, which carries
/// the enrolment routes when attached, or the enrolment API alone.
#[derive(Clone)]
enum Api {
    Desk(Arc<DeskApi>),
    Enrolment(Arc<EnrolmentApi>),
}

#[derive(clap::Args)]
struct DeskArgs {
    /// The relying-party origin the assertions must name, `https://host[:port]`.
    #[arg(long)]
    origin: String,
    /// The relying-party ID. Must equal the origin's host, which is the default.
    #[arg(long)]
    rp_id: Option<String>,
    #[command(flatten)]
    identity: IdentityArgs,
    #[command(flatten)]
    local: LocalDeskArgs,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Serve(args) => run_serve(*args).await,
        Command::Desk(args) => run_desk(*args).await,
    }
}

fn rp_for(origin: &str, rp_id: Option<&str>) -> Result<RelyingParty> {
    let host = origin
        .strip_prefix("https://")
        .context("--origin must start with https://")?;
    let host = host.split(':').next().unwrap_or(host);
    ensure!(!host.is_empty(), "--origin has no host");
    ensure!(
        rp_id.is_none_or(|id| id == host),
        "--rp-id must equal the --origin host"
    );
    RelyingParty::new(origin, rp_id.unwrap_or(host)).context("--origin / --rp-id")
}

fn identity_for(args: &IdentityArgs, clock: &Arc<dyn Clock>) -> Result<Arc<IdentitySource>> {
    let paths = IdentityPaths {
        certificate_chain: args.certificate_chain.clone(),
        private_key: args.private_key.clone(),
        trust_bundle: args.trust_bundle.clone(),
    };
    let source = IdentitySource::from_files_pinned(paths, clock.clone())
        .context("pinned workload identity")?;
    if let Some(id) = &args.expected_identity {
        let expected = SpiffeId::parse(id).context("--expected-identity")?;
        ensure!(
            source.current().spiffe_id() == &expected,
            "workload identity does not match --expected-identity"
        );
    }
    Ok(source)
}

fn spiffe_set(ids: &[String], flag: &str) -> Result<BTreeSet<SpiffeId>> {
    ids.iter()
        .map(|id| SpiffeId::parse(id).with_context(|| format!("{flag} {id}")))
        .collect()
}

/// Refuses an identity that is listed for more than one role on the desk
/// API. The page's identity must never be able to register a ticket
/// (`APR-012`), and the caller that opens enrolment sessions (`APR-017`) is
/// neither of the other two.
fn ensure_roles_disjoint(
    intake: &BTreeSet<SpiffeId>,
    ceremony: &BTreeSet<SpiffeId>,
    enrolment: &BTreeSet<SpiffeId>,
) -> Result<()> {
    ensure!(
        intake.is_disjoint(ceremony),
        "intake and ceremony identities must be disjoint"
    );
    ensure!(
        enrolment.is_disjoint(intake),
        "enrolment and intake identities must be disjoint"
    );
    ensure!(
        enrolment.is_disjoint(ceremony),
        "enrolment and ceremony identities must be disjoint"
    );
    Ok(())
}

fn destination_for(address: &str, spiffe_id: &str, flag: &str) -> Result<Destination> {
    let (host, port) = address
        .rsplit_once(':')
        .with_context(|| format!("{flag}: expected host:port"))?;
    let port: u16 = port.parse().with_context(|| format!("{flag}: port"))?;
    Ok(Destination {
        address: Address::new(host, port).with_context(|| format!("{flag}: host"))?,
        expected: ExpectedServer::Exact(SpiffeId::parse(spiffe_id).context("SPIFFE ID")?),
    })
}

/// The files a local desk reloads on `SIGHUP`.
struct RegistryFiles {
    registry: PathBuf,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    versions: PathBuf,
}

impl RegistryFiles {
    fn load(&self, now: tatarus_core::UnixMillis) -> Result<Registry> {
        let roots_bytes = read_bounded(&self.trust_roots)?;
        let roots =
            TrustRoots::load(&roots_bytes, &self.trust_roots_sha256).context("trust roots")?;
        let guard = VersionGuard::open(&self.versions).context("version guard")?;
        let envelope = read_bounded(&self.registry)?;
        Registry::load(&envelope, &roots, &guard, now).context("registry")
    }
}

struct LocalDeskParts {
    desk: Arc<LocalDesk>,
    api: Arc<DeskApi>,
    files: RegistryFiles,
}

async fn local_desk(
    args: &LocalDeskArgs,
    rp: RelyingParty,
    identity: &Arc<IdentitySource>,
    clock: &Arc<dyn Clock>,
) -> Result<LocalDeskParts> {
    let intake_callers = spiffe_set(&args.intake_caller, "--intake-caller")?;
    let ceremony_callers = spiffe_set(&args.ceremony_caller, "--ceremony-caller")?;
    ensure_roles_disjoint(&intake_callers, &ceremony_callers, &BTreeSet::new())?;
    let files = RegistryFiles {
        registry: args.registry.clone().context("--registry")?,
        trust_roots: args.trust_roots.clone().context("--trust-roots")?,
        trust_roots_sha256: Sha256Digest::from_hex(
            args.trust_roots_sha256
                .as_deref()
                .context("--trust-roots-sha256")?,
        )
        .context("--trust-roots-sha256")?,
        versions: args.versions.clone().context("--versions")?,
    };
    let registry = files.load(clock.now())?;
    let secret = read_secret(
        args.code_master_secret
            .as_deref()
            .context("--code-master-secret")?,
    )?;
    let mut desk = LocalDesk::new(
        registry,
        rp,
        secret,
        clock.clone(),
        DeskLimits {
            max_tickets: args.max_tickets,
            ..DeskLimits::default()
        },
    );
    if let Some(counter_path) = &args.authenticator_counter_postgres {
        let raw = read_private(counter_path).context("--authenticator-counter-postgres")?;
        let config = PostgresAuthenticatorCounterConfig::from_json_bytes(&raw)
            .map_err(anyhow::Error::msg)
            .context("--authenticator-counter-postgres")?;
        let store = PostgresAuthenticatorCounter::connect(&config, identity.clone(), clock.clone())
            .await
            .map_err(anyhow::Error::msg)
            .context("--authenticator-counter-postgres")?;
        desk = desk.with_authenticator_counter(Arc::new(store));
    }
    let desk = Arc::new(desk);
    let notifier: Arc<dyn Notifier> = match (&args.notifier_address, &args.notifier_spiffe_id) {
        (Some(address), Some(spiffe_id)) => Arc::new(WebhookNotifier::new(
            Client::new(identity.clone()),
            destination_for(address, spiffe_id, "--notifier-address")?,
            args.notifier_path.clone(),
            REMOTE_TIMEOUT,
        )),
        _ => {
            eprintln!(
                "tatarus-approval-verifier: no notice channel configured, all ticket intake will be refused"
            );
            Arc::new(RedactedLogNotifier)
        }
    };
    let api = Arc::new(DeskApi::new(
        desk.clone(),
        notifier,
        intake_callers,
        ceremony_callers,
    ));
    Ok(LocalDeskParts { desk, api, files })
}

async fn serve_desk_api(
    listen: SocketAddr,
    identity: Arc<IdentitySource>,
    trust_domain: TrustDomain,
    api: Api,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let tls = server_config(
        identity,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain]),
            require_pod_uid: false,
        },
    )
    .context("desk API TLS")?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("listen on {listen}"))?;
    eprintln!("tatarus-approval-verifier: desk API on {listen}");
    let handler = move |request, peer: Arc<tatarus_net::PeerIdentity>| {
        let api = api.clone();
        async move {
            match api {
                Api::Desk(api) => api.handle(request, &peer).await,
                Api::Enrolment(api) => api.handle(request, &peer).await,
            }
        }
    };
    let report = serve(listener, tls, ServerLimits::default(), handler, shutdown).await;
    eprintln!(
        "tatarus-approval-verifier: desk API stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let trust_domain = TrustDomain::parse(&args.identity.trust_domain).context("--trust-domain")?;
    let rp = rp_for(&args.origin, args.rp_id.as_deref())?;
    let identity = identity_for(&args.identity, &clock)?;
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);

    let origin_tls = OriginTls::from_pem(
        &read_bounded(&args.origin_certificate_chain)?,
        &read_private(&args.origin_private_key)?,
    )
    .context("origin TLS")?;
    let limits = OriginLimits {
        max_connections: args.max_connections,
        max_connections_per_address: args.max_connections_per_address,
        ..OriginLimits::default()
    };

    let mut local = None;
    let desk: Arc<dyn TicketDesk> = match (&args.desk_address, &args.desk_spiffe_id) {
        (Some(address), Some(spiffe_id)) => Arc::new(RemoteDesk::new(
            Client::new(identity.clone()),
            destination_for(address, spiffe_id, "--desk-address")?,
            REMOTE_TIMEOUT,
        )),
        _ => {
            ensure!(
                args.local.registry.is_some(),
                "give --desk-address and --desk-spiffe-id, or --registry with its files"
            );
            eprintln!(
                "tatarus-approval-verifier: the desk runs in this process; this deviates from APR-007 and APR-009, see the crate documentation"
            );
            let parts = local_desk(&args.local, rp.clone(), &identity, &clock).await?;
            let desk = parts.desk.clone();
            local = Some(parts);
            desk
        }
    };
    // The enrolment desk takes its own copy of the local desk's Registry;
    // the two are reloaded together.
    let enrolment_registry = match &local {
        Some(parts) => Some(parts.files.load(clock.now())?),
        None => None,
    };
    let enrolment = enrolment_desk(&args, &rp, &clock, enrolment_registry)?;
    let mut app = OriginApp::new(desk, &args.origin, &limits).map_err(anyhow::Error::msg)?;
    if let Some(enrolment) = &enrolment {
        app = app.with_enrolment(enrolment.desk.clone());
        if let Some(parts) = &local {
            ensure!(
                parts.api.attach_enrolment(enrolment.api.clone()),
                "the desk API already serves an enrolment API"
            );
        }
        eprintln!(
            "tatarus-approval-verifier: enrolment page under {}/enrol/",
            args.origin
        );
    }
    let app = Arc::new(app);

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listen on {}", args.listen))?;
    eprintln!(
        "tatarus-approval-verifier: signing page for {} on {}",
        args.origin, args.listen
    );

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let api = match (&local, &enrolment) {
        (Some(parts), _) => Some(Api::Desk(parts.api.clone())),
        (None, Some(enrolment)) => Some(Api::Enrolment(enrolment.api.clone())),
        (None, None) => None,
    };
    let mut desk_api = match (api, args.local.desk_listen) {
        (Some(api), Some(listen)) => {
            let mut stop = stop_rx.clone();
            Some(tokio::spawn(serve_desk_api(
                listen,
                identity.clone(),
                trust_domain,
                api,
                async move {
                    drop(stop.wait_for(|stopped| *stopped).await);
                },
            )))
        }
        _ => None,
    };
    let reloads = reload_task(
        identity.clone(),
        local
            .as_ref()
            .map(|parts| (parts.desk.clone(), &parts.files)),
        enrolment.as_ref().map(|enrolment| enrolment.desk.clone()),
        clock.clone(),
    );
    let mut stop = stop_rx.clone();
    let mut desk_api_failed: Option<anyhow::Error> = None;
    let report = tokio::select! {
        report = serve_origin(listener, origin_tls, limits, app, async move {
            tokio::select! {
                () = terminate() => {}
                _ = stop.wait_for(|stopped| *stopped) => {}
            }
        }) => Some(report),
        res = async {
            match desk_api.as_mut() {
                Some(handle) => handle.await,
                None => std::future::pending().await,
            }
        } => {
            desk_api = None;
            desk_api_failed = Some(match res {
                Ok(Ok(())) => anyhow::anyhow!("the desk API stopped unexpectedly"),
                Ok(Err(error)) => error.context("desk API"),
                Err(error) => anyhow::anyhow!("the desk API task failed: {error}"),
            });
            None
        }
        () = reloads => bail!("the reload task ended"),
    };
    stop_tx.send(true).ok();
    if let Some(desk_api) = desk_api {
        match desk_api.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(error.context("desk API")),
            Err(error) => bail!("the desk API task failed: {error}"),
        }
    }
    identity_reloader.abort();
    if let Some(error) = desk_api_failed {
        return Err(error);
    }
    if let Some(report) = report {
        eprintln!(
            "tatarus-approval-verifier: stopped; {} accepted, {} refused, {} cut off",
            report.connections_accepted, report.connections_refused, report.connections_cut_off
        );
    }
    Ok(())
}

async fn run_desk(args: DeskArgs) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let trust_domain = TrustDomain::parse(&args.identity.trust_domain).context("--trust-domain")?;
    let rp = rp_for(&args.origin, args.rp_id.as_deref())?;
    let identity = identity_for(&args.identity, &clock)?;
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let listen = args.local.desk_listen.context("--desk-listen")?;
    let parts = local_desk(&args.local, rp, &identity, &clock).await?;
    let reloads = reload_task(
        identity.clone(),
        Some((parts.desk.clone(), &parts.files)),
        None,
        clock.clone(),
    );
    tokio::select! {
        served = serve_desk_api(listen, identity.clone(), trust_domain, Api::Desk(parts.api.clone()), terminate()) => served?,
        () = reloads => bail!("the reload task ended"),
    }
    identity_reloader.abort();
    Ok(())
}

/// Reloads the identity, and the Registry of a local desk and of the
/// enrolment desk, on `SIGHUP`.
async fn reload_task(
    identity: Arc<IdentitySource>,
    local: Option<(Arc<LocalDesk>, &RegistryFiles)>,
    enrolment: Option<Arc<EnrolmentDesk>>,
    clock: Arc<dyn Clock>,
) {
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(hangup) => hangup,
        Err(error) => {
            eprintln!("tatarus-approval-verifier: SIGHUP is not available: {error}");
            std::future::pending::<()>().await;
            return;
        }
    };
    while hangup.recv().await.is_some() {
        match identity.reload() {
            Ok(()) => eprintln!("tatarus-approval-verifier: identity reloaded"),
            Err(error) => eprintln!(
                "tatarus-approval-verifier: identity not reloaded, the loaded identity stays in use: {error}"
            ),
        }
        if let Some((desk, files)) = &local {
            match files.load(clock.now()) {
                Ok(registry) => {
                    desk.replace_registry(registry);
                    eprintln!("tatarus-approval-verifier: registry reloaded");
                }
                Err(error) => eprintln!(
                    "tatarus-approval-verifier: registry not reloaded, the loaded registry stays in use: {error:#}"
                ),
            }
            // The Registry is not shared between the two desks, so the
            // enrolment desk loads its own copy of the same files.
            if let Some(enrolment) = &enrolment {
                match files.load(clock.now()) {
                    Ok(registry) => enrolment.replace_registry(registry),
                    Err(error) => eprintln!(
                        "tatarus-approval-verifier: enrolment registry not reloaded: {error:#}"
                    ),
                }
            }
        }
    }
}

async fn terminate() {
    let mut term = match signal(SignalKind::terminate()) {
        Ok(term) => term,
        Err(_) => {
            drop(tokio::signal::ctrl_c().await);
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(unix)]
const fn o_nofollow() -> i32 {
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
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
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
        0x20000
    }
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
        0x0080
    }
}

#[cfg(unix)]
fn current_euid() -> Result<u32> {
    if tokio::runtime::Handle::try_current().is_ok()
        && let Ok(cred) = tatarus_net::PeerCredPolicy::current_process()
    {
        return Ok(cred.uid);
    }
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
    {
        let _guard = rt.enter();
        if let Ok(cred) = tatarus_net::PeerCredPolicy::current_process() {
            return Ok(cred.uid);
        }
    }
    let meta = fs::metadata("/proc/self").context("determine process euid")?;
    Ok(meta.uid())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};

    ensure!(
        !path.as_os_str().as_bytes().ends_with(b"/"),
        "{} has a trailing path separator",
        path.display()
    );
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(o_nofollow() | o_nonblock());
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let size = metadata.len();
    ensure!(
        size <= MAX_FILE_BYTES,
        "{} is {size} bytes, over the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_FILE_BYTES,
        "{} grew past the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    Ok(bytes)
}

/// Reads an unsigned trust anchor (such as `--idp-bridge-key`): opened via
/// `O_NOFOLLOW | O_NONBLOCK` with regular-file, owner (`euid` or `0`), and
/// non-group/world-writable (`mode & 0o022 == 0`) checks on the opened fd.
fn read_trusted_public(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    };

    ensure!(
        !path.as_os_str().as_bytes().ends_with(b"/"),
        "{} has a trailing path separator",
        path.display()
    );
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(o_nofollow() | o_nonblock());
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let owner = metadata.uid();
    let euid = current_euid()?;
    ensure!(
        owner == euid || owner == 0,
        "{} is owned by uid {owner}, expected {euid} or 0",
        path.display()
    );
    let mode = metadata.mode() & 0o777;
    ensure!(
        mode & 0o022 == 0,
        "{} has mode {mode:04o}; group/world write bits must be clear",
        path.display()
    );
    let size = metadata.len();
    ensure!(
        size <= MAX_FILE_BYTES,
        "{} is {size} bytes, over the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_FILE_BYTES,
        "{} grew past the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    Ok(bytes)
}

/// Reads a file that holds private material: opened via `O_NOFOLLOW | O_NONBLOCK`
/// with all checks evaluated against the opened descriptor's `fstat` metadata
/// and read directly into a [`Zeroizing`] buffer.
fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};

    ensure!(
        !path.as_os_str().as_bytes().ends_with(b"/"),
        "{} has a trailing path separator",
        path.display()
    );
    let mut opts = fs::OpenOptions::new();
    opts.read(true).custom_flags(o_nofollow() | o_nonblock());
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.nlink() == 1,
        "{} has {} hard links; expected a single private link",
        path.display(),
        metadata.nlink()
    );
    ensure!(
        metadata.mode() & 0o077 == 0,
        "{} is readable by group or others; make it mode 0600",
        path.display()
    );
    let euid = current_euid()?;
    ensure!(
        metadata.uid() == euid || metadata.uid() == 0,
        "{} is owned by uid {}, expected uid {euid} or root",
        path.display(),
        metadata.uid()
    );
    let size = metadata.len();
    ensure!(
        size <= MAX_FILE_BYTES,
        "{} is {size} bytes, over the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    let mut bytes = Zeroizing::new(Vec::with_capacity(usize::try_from(size).unwrap_or(0)));
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= MAX_FILE_BYTES,
        "{} grew past the limit of {MAX_FILE_BYTES}",
        path.display()
    );
    Ok(bytes)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn decode_hex_32(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut iter = bytes.iter().copied();
    for slot in out.iter_mut() {
        let hi = hex_nibble(iter.next()?)?;
        let lo = hex_nibble(iter.next()?)?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn read_secret(path: &Path) -> Result<Secret<32>> {
    let bytes = read_private(path)?;
    if bytes.len() == 32 {
        return Secret::from_slice(&bytes).context("secret");
    }
    let text = std::str::from_utf8(&bytes).context("the secret is neither 32 bytes nor hex")?;
    let raw = decode_hex_32(text.trim())
        .context("the secret is neither 32 bytes nor 64 hex characters")?;
    Ok(Secret::new(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    #[test]
    fn remote_desk_accepts_the_chart_startup_contract() {
        let args = Args::try_parse_from([
            "tatarus-approval-verifier",
            "serve",
            "--listen",
            "0.0.0.0:8443",
            "--certificate-chain",
            "/run/tatarus/identity/tls.crt",
            "--private-key",
            "/run/tatarus/identity/tls.key",
            "--trust-bundle",
            "/run/tatarus/identity/ca.crt",
            "--trust-domain",
            "tatarus.example",
            "--expected-identity",
            "spiffe://tatarus.example/ns/approvals/sa/verifier",
            "--origin",
            "https://approve.example.org",
            "--origin-certificate-chain",
            "/run/tatarus/origin/tls.crt",
            "--origin-private-key",
            "/run/tatarus/origin/tls.key",
            "--desk-address",
            "tickets.desk.svc:9443",
            "--desk-spiffe-id",
            "spiffe://tatarus.example/ns/desk/sa/tickets",
        ])
        .unwrap();
        let Command::Serve(serve) = args.command else {
            panic!("expected serve")
        };
        assert!(serve.identity.expected_identity.is_some());
        assert!(serve.local.registry.is_none());
        assert_ne!(serve.identity.private_key, serve.origin_private_key);
    }

    fn ids(names: &[&str]) -> BTreeSet<SpiffeId> {
        names
            .iter()
            .map(|name| {
                SpiffeId::parse(&format!(
                    "spiffe://eval.example/ns/tatarus-system/sa/{name}"
                ))
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn no_identity_holds_two_roles_on_the_desk_api() {
        let none = BTreeSet::new();
        assert!(
            ensure_roles_disjoint(&ids(&["engine"]), &ids(&["verifier"]), &ids(&["bridge"]))
                .is_ok()
        );
        assert!(ensure_roles_disjoint(&none, &none, &none).is_ok());
        assert!(ensure_roles_disjoint(&ids(&["engine"]), &none, &ids(&["bridge"])).is_ok());

        // Intake and ceremony, as before.
        assert!(ensure_roles_disjoint(&ids(&["engine"]), &ids(&["engine"]), &none).is_err());
        // The enrolment role beside either of the other two.
        assert!(
            ensure_roles_disjoint(&ids(&["engine"]), &ids(&["verifier"]), &ids(&["engine"]))
                .is_err()
        );
        assert!(
            ensure_roles_disjoint(&ids(&["engine"]), &ids(&["verifier"]), &ids(&["verifier"]))
                .is_err()
        );
        // One shared identity among several is enough to refuse.
        assert!(
            ensure_roles_disjoint(
                &ids(&["engine", "other"]),
                &ids(&["verifier"]),
                &ids(&["bridge", "other"])
            )
            .is_err()
        );
    }

    #[test]
    fn read_private_accepts_owner_0600_and_rejects_symlinks_permissive_modes_and_directories() {
        let dir = TempDir::new().unwrap();
        let secret_path = dir.path().join("key.bin");
        fs::write(&secret_path, [0x42_u8; 32]).unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Positive: regular 0600 file owned by current uid succeeds.
        let loaded = read_private(&secret_path).unwrap();
        assert_eq!(loaded.as_slice(), &[0x42_u8; 32]);
        assert!(read_secret(&secret_path).is_ok());

        // Negative 1: symlink pointing to the 0600 file is rejected by O_NOFOLLOW.
        let link_path = dir.path().join("key-link.bin");
        symlink(&secret_path, &link_path).unwrap();
        assert!(read_private(&link_path).is_err());

        // Negative 2: group-readable (0640) or world-readable (0604) mode is rejected.
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_private(&secret_path).is_err());
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o604)).unwrap();
        assert!(read_private(&secret_path).is_err());

        // Negative 3: directory (even mode 0700) and trailing slash are rejected.
        let sub_dir = dir.path().join("subdir");
        fs::create_dir(&sub_dir).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_private(&sub_dir).is_err());
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();
        let with_slash = PathBuf::from(format!("{}/", secret_path.display()));
        assert!(read_private(&with_slash).is_err());
    }

    #[test]
    fn read_trusted_public_accepts_0644_and_rejects_symlinks_writable_modes_and_directories() {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("idp-bridge.pub");
        fs::write(&key_path, b"public-key-material").unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Positive: regular 0644 and 0600 files owned by current uid succeed.
        assert_eq!(
            read_trusted_public(&key_path).unwrap(),
            b"public-key-material"
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_trusted_public(&key_path).unwrap(),
            b"public-key-material"
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        // Negative 1: symlink is rejected by O_NOFOLLOW.
        let link_path = dir.path().join("idp-bridge-link.pub");
        symlink(&key_path, &link_path).unwrap();
        assert!(read_trusted_public(&link_path).is_err());

        // Negative 2: group-writable (0664) or world-writable (0646) modes are rejected.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_trusted_public(&key_path).is_err());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o646)).unwrap();
        assert!(read_trusted_public(&key_path).is_err());

        // Negative 3: directory and trailing slash are rejected.
        let sub_dir = dir.path().join("pubdir");
        fs::create_dir(&sub_dir).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(read_trusted_public(&sub_dir).is_err());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let with_slash = PathBuf::from(format!("{}/", key_path.display()));
        assert!(read_trusted_public(&with_slash).is_err());
    }

    #[test]
    fn read_bounded_accepts_regular_file_and_rejects_symlinks_and_trailing_slashes() {
        let dir = TempDir::new().unwrap();
        let doc_path = dir.path().join("roots.json");
        fs::write(&doc_path, b"{\"ok\":true}").unwrap();

        assert_eq!(read_bounded(&doc_path).unwrap(), b"{\"ok\":true}");

        let link_path = dir.path().join("roots-link.json");
        symlink(&doc_path, &link_path).unwrap();
        assert!(read_bounded(&link_path).is_err());

        let with_slash = PathBuf::from(format!("{}/", doc_path.display()));
        assert!(read_bounded(&with_slash).is_err());
    }
}
