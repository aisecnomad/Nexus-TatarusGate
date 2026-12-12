//! `tatarus-engined`: the Engine's egress authority as a process.
//!
//! ```text
//! tatarus-engined serve --config /etc/tatarus/engined.json
//! tatarus-engined check-config --config /etc/tatarus/engined.json
//! ```
//!
//! `check-config` reads the configuration, builds the destination table and
//! loads the state document once, opening no socket. `serve` does the same,
//! binds the socket and answers the sidecar until `SIGTERM` or `SIGINT`;
//! `SIGHUP` rereads the state document at once.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and start-up failures on stderr"
)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tatarus_engine::egress::freshness_label;
use tatarus_engined::log::StderrLog;
use tatarus_engined::{Config, Engined, FileEgressState};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the egress authority on its socket until terminated.
    Serve {
        /// The JSON configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate the configuration and load the state document once. Opens
    /// no socket, so it can run beside a process that is serving.
    CheckConfig {
        /// The JSON configuration file.
        #[arg(long)]
        config: PathBuf,
    },
}

/// Resolves on `SIGTERM` or `SIGINT`.
async fn terminated() {
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        // Without signal handlers the process could not be stopped cleanly,
        // so it does not keep serving: resolving here ends `serve`.
        tracing::error!("cannot install signal handlers");
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

/// Rereads the state document on every `SIGHUP`.
async fn reload_on_hangup(state: Arc<FileEgressState>) {
    let Ok(mut hangup) = signal(SignalKind::hangup()) else {
        tracing::warn!(
            "cannot install the SIGHUP handler; the state document is reread on the timer only"
        );
        return;
    };
    while hangup.recv().await.is_some() {
        match state.reload() {
            Ok(summary) => tracing::info!(
                trees = summary.trees,
                freshness = freshness_label(summary.freshness),
                "state document reloaded on SIGHUP"
            ),
            Err(error) => tracing::warn!(
                %error,
                "state document could not be reloaded on SIGHUP; the last verified document is kept"
            ),
        }
    }
}

async fn run(args: Args) -> Result<()> {
    match args.command {
        Command::CheckConfig { config } => {
            let checked = Config::load(&config)?.check()?;
            println!(
                "ok: {} destination rule(s), {} tree(s), heartbeat at {} ms, freshness {}",
                checked.destinations,
                checked.state.trees,
                checked.state.heartbeat.as_millis(),
                freshness_label(checked.state.freshness)
            );
            Ok(())
        }
        Command::Serve { config } => {
            let config = Config::load(&config)?;
            StderrLog::install(config.log_level.to_tracing()).context("install the logger")?;
            let engined = Engined::bind(&config)?;
            tracing::info!(
                socket = ?engined.socket_path(),
                sidecar_uid = config.sidecar_uid,
                destinations = config.destinations.len(),
                "egress authority listening"
            );
            let hangup = tokio::spawn(reload_on_hangup(Arc::clone(engined.state())));
            let report = engined.run(terminated()).await?;
            hangup.abort();
            tracing::info!(
                connections_cut_off = report.connections_cut_off,
                "egress authority stopped"
            );
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain names the file or step that failed, not what it
            // contained.
            eprintln!("tatarus-engined: {error:#}");
            ExitCode::FAILURE
        }
    }
}
