//! The boundary sidecar as a service.
//!
//! `serve` runs the proxy the agent is pointed at, after the three boundary
//! conditions are checked; a condition that fails is a refusal to serve,
//! because a sidecar that is not a boundary must not look like one.
//! `ruleset` prints the nftables ruleset the init container applies, and its
//! SHA-256, from the same configuration. `check-boundary` runs the three
//! checks and exits non-zero when any fails, for an operator or a readiness
//! probe.
//!
//! All three read one JSON configuration file; see `tatarus_sidecar::spec`.
//! `SIGTERM` and `SIGINT` stop `serve`: the listener closes at once, open
//! connections get the configured grace period, and the rest are cut.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr; the ruleset goes to a locked stdout handle"
)]

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tatarus_net::PeerCredPolicy;
use tatarus_sidecar::{
    BoundaryProbe, BoundaryReport, DecisionRecord, MAX_SPEC_BYTES, Proxy, Recorder, SidecarSpec,
    UdsAuthority, check_runtime, render_ruleset, ruleset_digest,
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the boundary conditions, then serve the proxy on loopback.
    Serve(ConfigArgs),
    /// Print the nftables ruleset for this configuration and its SHA-256.
    Ruleset(ConfigArgs),
    /// Check the three boundary conditions and exit non-zero if any fails.
    CheckBoundary(ConfigArgs),
}

#[derive(clap::Args)]
struct ConfigArgs {
    /// The JSON configuration file.
    #[arg(long)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Serve(args) => serve(&args.config).await,
        Command::Ruleset(args) => ruleset(&args.config),
        Command::CheckBoundary(args) => check_boundary(&args.config),
    }
}

fn load_spec(path: &Path) -> Result<SidecarSpec> {
    let bytes = read_bounded(path)?;
    SidecarSpec::parse(&bytes).with_context(|| format!("configuration {}", path.display()))
}

fn ruleset(config: &Path) -> Result<()> {
    let spec = load_spec(config)?;
    let text = render_ruleset(&spec.ruleset_spec()).context("render the ruleset")?;
    let digest = ruleset_digest(&text);
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .context("write the ruleset")?;
    stdout.flush().context("write the ruleset")?;
    eprintln!("tatarus-sidecar: ruleset sha256 {}", digest.to_hex());
    Ok(())
}

/// Runs the three checks and reports each failure on stderr.
fn boundary_report(spec: &SidecarSpec) -> Result<BoundaryReport> {
    let text = render_ruleset(&spec.ruleset_spec()).context("render the ruleset")?;
    let expected = ruleset_digest(&text);
    let process_uid = PeerCredPolicy::current_process()
        .context("read this process's uid")?
        .uid;
    let report = check_runtime(&BoundaryProbe {
        process_uid,
        sidecar_uid: spec.sidecar_uid(),
        agent_uid: spec.agent_uid(),
        exclusive_credentials: spec.config().exclusive_credentials(),
        credential_dir: spec.credential_dir(),
        ruleset_path: spec.ruleset_path(),
        expected_ruleset: &expected,
    });
    for failure in report.failures() {
        eprintln!(
            "tatarus-sidecar: boundary condition {:?} is not met: {}",
            failure.condition, failure.detail
        );
    }
    Ok(report)
}

fn check_boundary(config: &Path) -> Result<()> {
    let spec = load_spec(config)?;
    let report = boundary_report(&spec)?;
    ensure!(
        report.is_boundary(),
        "{} of 3 boundary conditions are not met; this sidecar is cooperative, not a boundary",
        report.failures().len()
    );
    eprintln!("tatarus-sidecar: all three boundary conditions are met");
    Ok(())
}

/// The service has no tracing subscriber. Emit one complete JSON line per
/// decision. Keep free-form reasons and transport diagnostics off stdout.
struct DecisionLog;

impl Recorder for DecisionLog {
    fn record(&self, record: DecisionRecord) {
        let Ok(serde_json::Value::Object(mut fields)) = serde_json::to_value(record) else {
            eprintln!("tatarus-sidecar: could not serialize the egress decision");
            return;
        };
        fields.remove("reason");
        fields.remove("detail");
        let event = serde_json::Value::Object(fields);
        if let Err(error) = writeln!(std::io::stdout().lock(), "{event}") {
            eprintln!("tatarus-sidecar: could not record the egress decision: {error}");
        }
    }
}

async fn serve(config: &Path) -> Result<()> {
    let spec = load_spec(config)?;
    let report = boundary_report(&spec)?;
    if !report.is_boundary() {
        bail!(
            "refusing to serve: {} of 3 boundary conditions are not met",
            report.failures().len()
        );
    }
    let authority = UdsAuthority::new(
        spec.config().engine_socket(),
        PeerCredPolicy {
            uid: spec.engine_uid(),
            gid: None,
        },
        spec.limits().authority_timeout,
    );
    let proxy = Arc::new(Proxy::new(
        spec.rules().to_vec(),
        authority,
        DecisionLog,
        spec.agent_uid(),
        *spec.limits(),
    ));
    let port = spec.config().listen_port();
    let listener = Proxy::<UdsAuthority, DecisionLog>::bind_loopback(port)
        .await
        .with_context(|| format!("listen on 127.0.0.1:{port}"))?;
    eprintln!(
        "tatarus-sidecar: serving {} on 127.0.0.1:{port}, {} rule(s), authority at {}",
        spec.config().sidecar_identity(),
        spec.rules().len(),
        spec.config().engine_socket()
    );
    let report = proxy.serve(listener, terminate()).await;
    eprintln!(
        "tatarus-sidecar: stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

/// Resolves on `SIGTERM` or `SIGINT`.
async fn terminate() {
    let mut term = match signal(SignalKind::terminate()) {
        Ok(term) => term,
        Err(error) => {
            eprintln!("tatarus-sidecar: SIGTERM is not available: {error}");
            std::future::pending::<()>().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Reads a regular file of at most [`MAX_SPEC_BYTES`], checking the handle
/// and not the path.
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(std::io::Error::from)
    .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let limit = u64::try_from(MAX_SPEC_BYTES).unwrap_or(u64::MAX);
    ensure!(
        metadata.len() <= limit,
        "{} is larger than {MAX_SPEC_BYTES} bytes",
        path.display()
    );
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        contents.len() <= MAX_SPEC_BYTES,
        "{} is larger than {MAX_SPEC_BYTES} bytes",
        path.display()
    );
    Ok(contents)
}
