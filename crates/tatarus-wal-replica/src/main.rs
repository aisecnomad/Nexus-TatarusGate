//! `tatarus-wal-replica serve`: one replica of a Receipt WAL cluster.
//!
//! The replica serves [`tatarus_wal::serve`] on mutual TLS: writers append
//! signed dispatch intents, outcomes, mint records, approval uses and
//! revocation acceptances, and readers page through them. Who may do which
//! is the cluster's access policy, a document a platform administrator
//! signed ([`tatarus_wal_replica::policy`]).
//!
//! Nothing is served until every check has passed. The replica refuses to
//! start when:
//!
//! - `--cluster` is not a cluster name;
//! - the state directory is not a directory that only this user can write,
//!   or another process holds its version guard;
//! - the trust-roots document is not the one `--trust-roots-sha256` pins;
//! - its own certificate is unreadable, expired, not yet valid, or names a
//!   SPIFFE ID outside the trust domain of the trust roots;
//! - the access policy fails a check of
//!   [`WalAccessPolicy::verify`](tatarus_wal_replica::policy::WalAccessPolicy::verify):
//!   it is not signed by a platform administrator of the trust roots, is for
//!   another cluster, does not list this replica, or is older than a policy
//!   this replica accepted;
//! - its log cannot be opened: a directory that others can reach, or damage
//!   anywhere but a torn last frame.
//!
//! Every caller must present a certificate that names its pod. A replica
//! refuses an intent or an outcome of an operation from another instance of
//! the workload than the one that dispatched it, and the pod is how it tells
//! instances apart.
//!
//! # Signals
//!
//! `SIGHUP` reads the workload identity again. The identity is also re-read
//! every [`IDENTITY_RELOAD_INTERVAL`], and is held to the SPIFFE ID it
//! started with. The access policy and the trust roots are read at start
//! only, because the replica server takes its configuration once: a new
//! policy takes effect when each replica restarts, and the cluster keeps its
//! quorum if they restart one at a time. `SIGTERM` and `SIGINT` stop the
//! replica: it stops accepting, gives requests in flight the node drain
//! period to finish, and closes its log.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{Clock, Sha256Digest, SystemClock};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::{IdentityPaths, IdentitySource, ServerTlsPolicy, server_config};
use tatarus_trust::{TrustRoots, VersionGuard};
use tatarus_wal::store::default_log_options;
use tatarus_wal::{ReplicaConfig, WalStore, serve};
use tatarus_wal_replica::files::{MAX_FILE_BYTES, check_state_directory, read_file};
use tatarus_wal_replica::log::stderr_log;
use tatarus_wal_replica::policy::{WalAccessPolicy, is_cluster_name};
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::Level;

/// How often the identity files are checked for a renewed certificate.
const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// The name the replica's diagnostics carry.
const PROGRAM: &str = "tatarus-wal-replica";

/// The access policy's version guard, in the state directory.
const VERSION_FILE: &str = "wal-access-versions.json";

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve one replica of a Receipt WAL cluster.
    Serve(Box<ServeArgs>),
}

#[derive(clap::Args)]
struct ServeArgs {
    /// The address to accept writers and readers on.
    #[arg(long)]
    listen: SocketAddr,
    /// This replica's certificate chain, leaf first.
    #[arg(long)]
    certificate_chain: PathBuf,
    /// This replica's private key. Group and others must have no access.
    #[arg(long)]
    private_key: PathBuf,
    /// The trust bundle callers' certificates are verified against.
    #[arg(long)]
    trust_bundle: PathBuf,
    /// The signed trust-roots document: the platform administrators who sign
    /// the access policy, and the enrolment root that certifies node audit
    /// keys.
    #[arg(long)]
    trust_roots: PathBuf,
    /// The SHA-256 the trust-roots document must have, 64 hex characters.
    #[arg(long)]
    trust_roots_sha256: String,
    /// The cluster this replica belongs to, as the access policy names it.
    #[arg(long)]
    cluster: String,
    /// The cluster's access policy: a DSSE envelope that a platform
    /// administrator signed.
    #[arg(long)]
    access_policy: PathBuf,
    /// The directory of the replica's log. It is created if it does not
    /// exist; only this user may reach it.
    #[arg(long)]
    store_dir: PathBuf,
    /// A directory that only this user can write and that survives a
    /// restart. The access policy's version guard is kept here.
    #[arg(long)]
    state_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Serve(args) => run(*args).await,
    }
}

async fn run(args: ServeArgs) -> Result<()> {
    // Installed before anything else: until a handler is installed, SIGHUP's
    // default action ends the process, so a reload sent while the replica
    // starts would stop it instead.
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    let terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let interrupt = signal(SignalKind::interrupt()).context("SIGINT handler")?;
    // Without a subscriber what the replica and its libraries report would
    // go nowhere: a refused contradiction, a disk that failed, a certificate
    // that expired.
    tracing::subscriber::set_global_default(stderr_log(PROGRAM, Level::INFO))
        .context("diagnostics")?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    // Every flag is checked before a file is read or the version guard moves.
    if !is_cluster_name(&args.cluster) {
        bail!(
            "--cluster {:?} is not a cluster name: 1 to 63 lowercase letters, digits and \
             hyphens, not starting or ending with a hyphen",
            args.cluster
        );
    }
    let roots_digest =
        Sha256Digest::from_hex(&args.trust_roots_sha256).context("--trust-roots-sha256")?;

    check_state_directory(&args.state_dir).context("--state-dir")?;
    // Held until the replica stops: the guard's lock keeps a second replica
    // process from accepting versions into the same record.
    let versions = VersionGuard::open(&args.state_dir.join(VERSION_FILE)).context("--state-dir")?;

    let roots = Arc::new(
        TrustRoots::load(
            &read_file(&args.trust_roots, MAX_FILE_BYTES).context("--trust-roots")?,
            &roots_digest,
        )
        .context("--trust-roots")?,
    );
    let trust_domain = roots.trust_domain().clone();

    // Pinned to the SPIFFE ID it starts with: the policy is verified for
    // that replica, and a reload must not make this process another one.
    let identity = IdentitySource::from_files_pinned(
        IdentityPaths {
            certificate_chain: args.certificate_chain,
            private_key: args.private_key,
            trust_bundle: args.trust_bundle,
        },
        clock.clone(),
    )
    .context("workload identity")?;
    let replica = identity.current().spiffe_id().clone();
    if replica.trust_domain() != trust_domain.as_str() {
        bail!(
            "this replica's certificate names {replica}, outside the trust domain {trust_domain} \
             of the trust roots"
        );
    }

    let envelope: Envelope = parse_as(
        &read_file(&args.access_policy, MAX_FILE_BYTES).context("--access-policy")?,
        &Limits {
            max_bytes: usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX),
            ..Limits::DEFAULT
        },
    )
    .context("--access-policy is not a DSSE envelope")?;
    let policy = WalAccessPolicy::verify(
        &envelope,
        &roots,
        &versions,
        &args.cluster,
        &replica,
        clock.now(),
    )
    .context("--access-policy")?;
    tracing::info!(
        version = policy.version(),
        cluster = %args.cluster,
        "access policy accepted"
    );

    let store_dir = args.store_dir;
    let (store, opened) =
        tokio::task::spawn_blocking(move || WalStore::open(&store_dir, default_log_options()))
            .await
            .context("opening the log")?
            .context("--store-dir")?;
    tracing::info!(
        records = opened.log.records,
        segments = opened.log.segments,
        "log opened"
    );
    if opened.log.dropped_bytes > 0 {
        tracing::warn!(
            dropped_bytes = opened.log.dropped_bytes,
            "the log ended in a torn frame, which was cut: a write that was never acknowledged"
        );
    }
    if opened.repeated_entries > 0 || opened.conflicting_entries > 0 {
        tracing::warn!(
            repeated = opened.repeated_entries,
            conflicting = opened.conflicting_entries,
            "the log holds entries this replica would not have written: something else wrote \
             to it"
        );
    }

    let tls = server_config(
        identity.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain]),
            require_pod_uid: true,
        },
    )
    .context("server TLS")?;
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listen on {}", args.listen))?;
    let address = listener
        .local_addr()
        .map_or_else(|_| args.listen.to_string(), |address| address.to_string());
    tracing::info!(
        replica = %replica,
        cluster = %args.cluster,
        "serving on {address}"
    );

    // Without this the identity would be read once and served until it
    // expired, whatever was renewed on disk.
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let reloads = {
        let identity = identity.clone();
        async move {
            while hangup.recv().await.is_some() {
                match identity.reload() {
                    Ok(()) => tracing::info!("identity reloaded"),
                    Err(error) => tracing::warn!(
                        %error,
                        "identity not reloaded, the loaded identity stays in use"
                    ),
                }
            }
        }
    };
    let config = ReplicaConfig {
        identity: replica,
        access: policy.into_access(),
        roots,
        clock,
        limits: ReplicaConfig::default_limits(),
    };
    let report = tokio::select! {
        report = serve(listener, tls, store, opened, config, stopped(terminate, interrupt)) => report,
        () = reloads => bail!("the SIGHUP stream ended"),
    };
    identity_reloader.abort();
    drop(versions);
    tracing::info!(connections_cut_off = report.connections_cut_off, "stopped");
    Ok(())
}

/// Resolves on `SIGTERM` or `SIGINT`, through handlers installed at start.
async fn stopped(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}
