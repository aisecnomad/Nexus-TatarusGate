//! The connector as a service, and the record store it fronts.
//!
//! `serve` runs the connector: a mutual-TLS listener for the gateway, the
//! OAuth resource server for the gateway's credentials, and a client of the
//! record store over its Unix socket. `backend` runs the record store itself
//! for the Release 1a path: an in-memory store that answers only a process of
//! the expected user that presents the backend credential. The two run as
//! different users so that the credential file is readable by the connector
//! alone, and nothing in the agent's or the proxy's network can reach the
//! socket.
//!
//! `SIGHUP` makes `serve` reload the trust roots, the entry catalog and the
//! Token Service's working certificates. A reload that fails keeps the trust
//! that is in use and says so on stderr.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr"
)]

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tatarus_connector::uds::{BackendCredential, UdsBackend, serve_backend};
use tatarus_connector::{Authorizer, Connector, MemoryBackend, Record, TokenTrust};
use tatarus_core::{Clock, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::{
    IdentityPaths, IdentitySource, PeerCredPolicy, ServerLimits, ServerTlsPolicy, SocketMode,
    UdsListener, serve, server_config,
};
use tatarus_token_service::entry_file::SignedEntryCatalog;
use tatarus_token_service::{MIN_ENTRY_REVIEWERS, OAuthResourceServer};
use tatarus_trust::TrustRoots;
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

/// The largest file this service reads: a trust-roots document, an entry
/// catalog, a working-certificate set or a seed file. Each is a few kilobytes.
const MAX_FILE_BYTES: u64 = 1 << 20;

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
}

#[derive(clap::Args)]
struct ServeArgs {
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
    /// The signed trust-roots document.
    #[arg(long)]
    trust_roots: PathBuf,
    /// The expected SHA-256 of the trust-roots document, 64 hex characters.
    #[arg(long)]
    trust_roots_sha256: String,
    /// The signed entry catalog, which names the forwarding gateways.
    #[arg(long)]
    entry_catalog: PathBuf,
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
}

#[derive(clap::Args)]
struct BackendArgs {
    /// The Unix socket to listen on. Its directory must exist and belong to
    /// this user.
    #[arg(long)]
    socket: PathBuf,
    /// The file that holds the backend credential.
    #[arg(long)]
    credential: PathBuf,
    /// The user the connector runs as. Defaults to this process's user.
    #[arg(long)]
    connector_uid: Option<u32>,
    /// Records to hold at start: a JSON array of `{"id", "body", "notes"}`.
    #[arg(long)]
    seed: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Serve(args) => run_connector(*args).await,
        Command::Backend(args) => run_backend(args).await,
    }
}

/// The files `serve` can reload while it runs.
struct TrustFiles {
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    entry_catalog: PathBuf,
    working_certificates: PathBuf,
}

impl TrustFiles {
    fn load(&self, now: tatarus_core::UnixMillis) -> Result<(TokenTrust, SignedEntryCatalog)> {
        let roots_bytes = read_bounded(&self.trust_roots)?;
        let roots =
            TrustRoots::load(&roots_bytes, &self.trust_roots_sha256).context("trust roots")?;
        let catalog_bytes = read_bounded(&self.entry_catalog)?;
        let catalog =
            SignedEntryCatalog::load_from_bytes(&catalog_bytes, &roots, MIN_ENTRY_REVIEWERS, now)
                .context("entry catalog")?;
        let certificates_bytes = read_bounded(&self.working_certificates)?;
        let working_certificates: Vec<Envelope> =
            serde_json::from_slice(&certificates_bytes).context("working certificates")?;
        ensure!(
            !working_certificates.is_empty(),
            "the working-certificate set is empty: no credential could verify"
        );
        Ok((
            TokenTrust {
                roots,
                working_certificates,
            },
            catalog,
        ))
    }
}

async fn run_connector(args: ServeArgs) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let trust_domain = TrustDomain::parse(&args.trust_domain).context("--trust-domain")?;
    let resource = ResourceUri::parse(&args.resource).context("--resource")?;
    let issuer = ResourceUri::parse(&args.issuer).context("--issuer")?;
    let token_service = SpiffeId::parse(&args.token_service).context("--token-service")?;
    let files = TrustFiles {
        trust_roots: args.trust_roots,
        trust_roots_sha256: Sha256Digest::from_hex(&args.trust_roots_sha256)
            .context("--trust-roots-sha256")?,
        entry_catalog: args.entry_catalog,
        working_certificates: args.working_certificates,
    };
    let (trust, catalog) = files.load(clock.now())?;
    ensure!(
        catalog.spiffe_by_uri(&resource).is_some(),
        "the entry catalog has no backend at {resource}"
    );
    ensure!(
        !catalog.forwarding_gateways().is_empty(),
        "the entry catalog names no forwarding gateway: no credential could reach this connector"
    );

    let identity = IdentitySource::from_files(
        IdentityPaths {
            certificate_chain: args.certificate_chain,
            private_key: args.private_key,
            trust_bundle: args.trust_bundle,
        },
        clock.clone(),
    )
    .context("workload identity")?;
    let tls = server_config(
        identity,
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain]),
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

    let authorizer = Authorizer::new(
        OAuthResourceServer::new(resource, issuer, token_service).with_catalog(&catalog),
        trust,
    )
    .with_replay_capacity(args.replay_capacity);
    let connector = Arc::new(
        Connector::new(authorizer, Arc::new(backend), clock.clone()).context("connector")?,
    );

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listen on {}", args.listen))?;
    eprintln!(
        "tatarus-connector: serving {} on {}",
        args.resource, args.listen
    );

    let handler = {
        let connector = connector.clone();
        move |request, peer: Arc<tatarus_net::PeerIdentity>| {
            let connector = connector.clone();
            async move { connector.handle(request, &peer).await }
        }
    };
    let reloads = {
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
                match files.load(clock.now()) {
                    Ok((trust, _catalog)) => {
                        connector.authorizer().replace_trust(trust);
                        eprintln!("tatarus-connector: trust reloaded");
                    }
                    Err(error) => eprintln!(
                        "tatarus-connector: trust not reloaded, the loaded trust stays in use: {error:#}"
                    ),
                }
            }
        }
    };
    let report = tokio::select! {
        report = serve(listener, tls, ServerLimits::default(), handler, terminate()) => report,
        () = reloads => bail!("the reload task ended"),
    };
    eprintln!(
        "tatarus-connector: stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

async fn run_backend(args: BackendArgs) -> Result<()> {
    let credential = Arc::new(read_credential(&args.credential)?);
    let store = Arc::new(MemoryBackend::new());
    if let Some(seed) = &args.seed {
        let records: Vec<Record> =
            serde_json::from_slice(&read_bounded(seed)?).context("seed records")?;
        for record in records {
            store.seed(record);
        }
    }
    let policy = PeerCredPolicy {
        uid: match args.connector_uid {
            Some(uid) => uid,
            None => PeerCredPolicy::current_process()?.uid,
        },
        gid: None,
    };
    let listener = UdsListener::bind(&args.socket, SocketMode::OwnerOnly)
        .with_context(|| format!("bind {}", args.socket.display()))?;
    eprintln!(
        "tatarus-connector: record store on {}",
        args.socket.display()
    );
    let report = serve_backend(
        listener,
        policy,
        ServerLimits::default(),
        store,
        credential,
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

fn read_credential(path: &Path) -> Result<BackendCredential> {
    let bytes = Zeroizing::new(read_bounded(path)?);
    let text = Zeroizing::new(
        String::from_utf8(bytes.to_vec()).context("the backend credential is not UTF-8")?,
    );
    BackendCredential::parse(&text).context("backend credential")
}

/// Reads a regular file of at most [`MAX_FILE_BYTES`].
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path).with_context(|| format!("read {}", path.display()))?;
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
    fs::read(path).with_context(|| format!("read {}", path.display()))
}
