//! `tatarus-inspectd`: the inspection service as a process.
//!
//! ```text
//! tatarus-inspectd serve --config /etc/tatarus/inspectd.json
//! tatarus-inspectd check-config --config /etc/tatarus/inspectd.json
//! ```
//!
//! `check-config` loads and verifies every input that needs no network: the
//! pins, the model families, the shares, the callers and the identity files.
//! It opens no socket. `serve` does the same, then serves `/v1/classify` and
//! `/v1/audit` over mutual TLS until `SIGTERM` or `SIGINT`. The identity files
//! are re-read every [`IDENTITY_RELOAD_INTERVAL`] and on `SIGHUP`; a reload
//! that fails keeps the loaded identity and says so.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and start-up failures on stderr"
)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tatarus_core::{Clock, SystemClock};
use tatarus_inspectd::config::{Checked, Config};
use tatarus_inspectd::deep_path::{DeepPath, UpstreamAuditor};
use tatarus_inspectd::fast_path::{FastPath, UpstreamClassifier};
use tatarus_inspectd::log::StderrLog;
use tatarus_inspectd::server::{InspectionApi, serve_inspection};
use tatarus_net::{Client, IdentitySource, server_config};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

/// How often the identity files are checked for a renewed certificate.
const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the inspection endpoints until terminated.
    Serve {
        /// The configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify the configuration and the files it names. It opens no socket.
    CheckConfig {
        /// The configuration file.
        #[arg(long)]
        config: PathBuf,
    },
}

async fn terminated() {
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without signal handlers the process could not be stopped cleanly,
        // so it does not start serving. Waiting here would be a service that
        // ignores `SIGTERM`.
        tracing::error!("cannot install signal handlers");
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

/// Reloads the identity on `SIGHUP`, for as long as the process runs.
async fn reload_on_hangup(identity: Arc<IdentitySource>) {
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(hangup) => hangup,
        Err(error) => {
            tracing::warn!(%error, "SIGHUP is not available; the identity reloads on its interval alone");
            std::future::pending::<()>().await;
            return;
        }
    };
    while hangup.recv().await.is_some() {
        match identity.reload() {
            Ok(()) => tracing::info!("identity reloaded"),
            Err(error) => tracing::warn!(
                %error,
                "identity not reloaded; the loaded identity stays in use"
            ),
        }
    }
}

fn describe(checked: &Checked) -> String {
    format!(
        "identity {}, {} classify caller(s), {} audit caller(s), {} tenant(s), detector {} {}, upstream classifier {}, auditor model {} ({}), upstream auditor {}",
        checked.spiffe_id,
        checked.classify_callers.len(),
        checked.audit_callers.len(),
        checked.deep_path.admission.tenants.len(),
        checked.detector_pin.model_id,
        checked.detector_pin.version,
        checked.upstream_classifier.as_ref().map_or_else(
            || "none (deterministic scanners only)".to_owned(),
            |upstream| format!("{} {}", upstream.pin.model_id, upstream.pin.version)
        ),
        checked.deep_path.pin.model_id(),
        checked.deep_path.pin.model_family(),
        checked.upstream.as_ref().map_or_else(
            || "none (every audit is unsure)".to_owned(),
            |upstream| { upstream.pin.model_id().to_owned() }
        ),
    )
}

async fn run_serve(checked: Checked) -> Result<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let identity = IdentitySource::from_files_pinned(checked.identity.clone(), clock.clone())
        .context("workload identity")?;
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let tls =
        server_config(identity.clone(), checked.tls_policy.clone()).context("listener TLS")?;

    let upstream_classifier =
        checked
            .upstream_classifier
            .as_ref()
            .map(|target| UpstreamClassifier {
                client: Client::new(identity.clone()),
                destination: target.destination.clone(),
                pin: target.pin.clone(),
            });
    let fast_path = Arc::new(FastPath::with_upstream(
        checked.detector_pin.clone(),
        checked.fast_path_limits,
        upstream_classifier,
        clock.clone(),
    ));
    let upstream = checked.upstream.as_ref().map(|target| UpstreamAuditor {
        client: Client::new(identity.clone()),
        destination: target.destination.clone(),
        pin: target.pin.clone(),
    });
    let deep_path =
        Arc::new(DeepPath::new(checked.deep_path.clone(), upstream, clock).context("deep path")?);
    let workers = deep_path.spawn_workers();
    if checked.classify_callers.is_empty() {
        tracing::warn!("no classify_callers; nobody can classify");
    }
    if checked.audit_callers.is_empty() {
        tracing::warn!("no audit_callers; nobody can audit");
    }
    if !deep_path.has_upstream() {
        tracing::warn!("no upstream_auditor; every admitted audit is answered unsure");
    }
    let api = Arc::new(InspectionApi::new(
        fast_path,
        deep_path,
        checked.classify_callers.clone(),
        checked.audit_callers.clone(),
        checked.body_limits,
    ));

    let listener = TcpListener::bind(checked.listen)
        .await
        .with_context(|| format!("listen on {}", checked.listen))?;
    let addr = listener
        .local_addr()
        .map_or_else(|_| "unknown".to_owned(), |addr| addr.to_string());
    tracing::info!(addr, identity = %checked.spiffe_id, "inspection service listening");

    let report = tokio::select! {
        report = serve_inspection(listener, tls, checked.server_limits, api, terminated()) => report,
        () = reload_on_hangup(identity.clone()) => bail!("the reload task ended"),
    };
    identity_reloader.abort();
    drop(workers);
    tracing::info!(
        connections_cut_off = report.connections_cut_off,
        "inspection service stopped"
    );
    Ok(())
}

async fn run(args: Args) -> Result<()> {
    match args.command {
        Command::CheckConfig { config } => {
            let checked = Config::load(&config)?.check()?;
            println!("ok: {}", describe(&checked));
            Ok(())
        }
        Command::Serve { config } => {
            StderrLog::install().context("install the logger")?;
            let checked = Config::load(&config)?.check()?;
            tracing::info!(configuration = %describe(&checked), "configuration checked");
            run_serve(checked).await
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain names the file or step that failed. It holds no
            // secret: the loaders report what they were reading, not what it
            // contained.
            eprintln!("tatarus-inspectd: {error:#}");
            ExitCode::FAILURE
        }
    }
}
