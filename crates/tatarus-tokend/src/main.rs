//! `tatarus-tokend`: the Token Service as a process.
//!
//! ```text
//! tatarus-tokend serve --config /etc/tatarus/tokend.json
//! tatarus-tokend check-config --config /etc/tatarus/tokend.json
//! ```
//!
//! `check-config` loads and verifies every input that needs no network (trust roots, signed
//! catalog, key store, node chain) and exits. `serve` does the same, then joins the
//! Revocation service, the Receipt WAL and the workload identity source, and serves until it
//! receives `SIGTERM` or `SIGINT`.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and start-up failures on stderr"
)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tatarus_tokend::config::Config;
use tatarus_tokend::log::StderrLog;
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the token endpoints until terminated.
    Serve {
        /// The configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify the configuration and the files it names. It opens no socket, records nothing and
    /// takes no lock, so it can run beside a node that is serving.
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
        // Without signal handlers the process could not be stopped cleanly, so it does not
        // start. Waiting forever here would be a service that ignores `SIGTERM`.
        tracing::error!("cannot install signal handlers");
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

async fn run(args: Args) -> Result<()> {
    match args.command {
        Command::CheckConfig { config } => {
            let checked = Config::load(&config)?.check()?;
            println!(
                "ok: entry catalog version {}, receipt WAL node {}",
                checked.catalog_version(),
                checked.node_subject()
            );
            Ok(())
        }
        Command::Serve { config } => {
            StderrLog::install().context("install the logger")?;
            let running = Config::load(&config)?.start().await?;
            let addr = running
                .local_addr()
                .map_or_else(|_| "unknown".to_owned(), |addr| addr.to_string());
            tracing::info!(addr, "token service listening");
            running.run(terminated()).await;
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain names the file or step that failed. It holds no secret: the loaders
            // report what they were reading, not what it contained.
            eprintln!("tatarus-tokend: {error:#}");
            ExitCode::FAILURE
        }
    }
}
