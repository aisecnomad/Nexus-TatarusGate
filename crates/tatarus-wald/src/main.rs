//! `tatarus-wald`: a Receipt WAL replica as a process.
//!
//! ```text
//! tatarus-wald serve --config /etc/tatarus/wald.json
//! tatarus-wald check-config --config /etc/tatarus/wald.json
//! ```
//!
//! `check-config` verifies the trust roots and the signed access document and exits. `serve`
//! also opens the log, binds the listener, records the document's version and serves until
//! it receives `SIGTERM` or `SIGINT`.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and start-up failures on stderr"
)]

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tatarus_wald::config::Config;
use tatarus_wald::log::StderrLog;
use tokio::signal::unix::{SignalKind, signal};

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the replica endpoints until terminated.
    Serve {
        /// The configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify the configuration and the files it names. It opens no socket and no log, records
    /// nothing and takes no lock, so it can run beside a replica that is serving.
    CheckConfig {
        /// The configuration file.
        #[arg(long)]
        config: PathBuf,
    },
}

async fn run(args: Args) -> Result<()> {
    match args.command {
        Command::CheckConfig { config } => {
            let checked = Config::load(&config)?.check()?;
            println!(
                "ok: replica {}, access document version {} sha256:{}",
                checked.replica(),
                checked.access_version(),
                checked.access_digest()
            );
            Ok(())
        }
        Command::Serve { config } => {
            StderrLog::install().context("install the logger")?;
            // The handlers are installed before anything is opened. A replica that could not
            // be stopped cleanly does not start, and a signal that arrives while the log is
            // being read is not lost.
            let (mut term, mut int, mut hangup) = match (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
                signal(SignalKind::hangup()),
            ) {
                (Ok(term), Ok(int), Ok(hangup)) => (term, int, hangup),
                _ => bail!("cannot install signal handlers"),
            };
            // A start can take seconds: the Workload API may not answer at once, and the
            // whole log is read. A signal in that time ends the start. A read of the log that
            // has begun runs to its end first, on a thread that cannot be interrupted.
            let running = tokio::select! {
                started = Config::load(&config)?.start() => started?,
                _ = term.recv() => bail!("terminated before the replica was listening"),
                _ = int.recv() => bail!("interrupted before the replica was listening"),
            };
            let addr = running
                .local_addr()
                .map_or_else(|_| "unknown".to_owned(), |addr| addr.to_string());
            let opened = *running.opened();
            if opened.log.dropped_bytes > 0 {
                tracing::warn!(
                    dropped_bytes = opened.log.dropped_bytes,
                    "the log ended in a partly written record, which was cut; it was never \
                     acknowledged"
                );
            }
            if opened.repeated_entries > 0 || opened.conflicting_entries > 0 {
                tracing::error!(
                    repeated_entries = opened.repeated_entries,
                    conflicting_entries = opened.conflicting_entries,
                    "the log holds entries a replica never writes: run reconciliation"
                );
            }
            tracing::info!(
                addr,
                replica = %running.replica(),
                access_version = running.access_version(),
                records = opened.log.records,
                "receipt WAL replica listening"
            );
            let reloader = running.access_reloader();
            let report = running
                .run(async {
                    loop {
                        tokio::select! {
                            _ = term.recv() => break,
                            _ = int.recv() => break,
                            _ = hangup.recv() => {
                                match reloader.reload() {
                                    Ok(version) => tracing::info!(
                                        access_version = version,
                                        "access document reloaded"
                                    ),
                                    Err(error) => tracing::error!(
                                        %error,
                                        "access document not reloaded; the loaded grants stay in use"
                                    ),
                                }
                            }
                        }
                    }
                })
                .await;
            tracing::info!(
                connections_cut_off = report.connections_cut_off,
                "receipt WAL replica stopped"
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
            // The chain names the file or step that failed. It holds no secret: the loaders
            // report what they were reading, not what it contained.
            eprintln!("tatarus-wald: {error:#}");
            ExitCode::FAILURE
        }
    }
}
