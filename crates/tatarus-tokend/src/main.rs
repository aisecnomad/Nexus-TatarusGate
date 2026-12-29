//! `tatarus-tokend`: the Token Service as a process.
//!
//! ```text
//! tatarus-tokend serve --config /etc/tatarus/tokend.json
//! tatarus-tokend check-config --config /etc/tatarus/tokend.json
//! ```
//!
//! `check-config` checks the trust roots, signed catalog, key manager and node chain,
//! then exits. `serve` performs those checks, then joins the
//! Revocation service, the Receipt WAL and the workload identity source, and serves until it
//! receives `SIGTERM` or `SIGINT`.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and start-up failures on stderr"
)]

use std::num::NonZeroU16;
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
    Serve(ConfigArgs),
    /// Verify the files and open the key manager without updating version state.
    /// PKCS#11 login may contact a remote token.
    CheckConfig(ConfigArgs),
}

#[derive(clap::Args)]
struct ConfigArgs {
    /// The configuration file.
    #[arg(long)]
    config: PathBuf,
    /// Require this token listener port and a disabled Desk unless --expected-desk-port is supplied.
    #[arg(long)]
    expected_token_port: Option<NonZeroU16>,
    /// Require a hosted Approval Desk on this separate port.
    #[arg(long, requires = "expected_token_port")]
    expected_desk_port: Option<NonZeroU16>,
}

impl ConfigArgs {
    fn load(self) -> Result<Config> {
        let config = Config::load(&self.config)?;
        if let Some(port) = self.expected_token_port {
            config.check_listener_ports(port, self.expected_desk_port)?;
        }
        Ok(config)
    }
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
        Command::CheckConfig(args) => {
            let checked = args.load()?.check()?;
            println!(
                "ok: entry catalog version {}, receipt WAL node {}",
                checked.catalog_version(),
                checked.node_subject()
            );
            Ok(())
        }
        Command::Serve(args) => {
            StderrLog::install().context("install the logger")?;
            let running = args.load()?.start().await?;
            let addr = running
                .local_addr()
                .map_or_else(|_| "unknown".to_owned(), |addr| addr.to_string());
            match running.approval_desk_addr() {
                Ok(Some(desk_addr)) => {
                    tracing::info!(addr, approval_desk_addr = %desk_addr, "token service listening");
                }
                Ok(None) => {
                    tracing::info!(addr, "token service listening");
                }
                Err(_) => {
                    tracing::info!(
                        addr,
                        approval_desk_addr = "unknown",
                        "token service listening"
                    );
                }
            }
            running.run(terminated()).await;
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match Box::pin(run(Args::parse())).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // The chain names the file or step that failed. It holds no secret: the loaders
            // report what they were reading, not what it contained.
            eprintln!("tatarus-tokend: {error:#}");
            ExitCode::FAILURE
        }
    }
}
