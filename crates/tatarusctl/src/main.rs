//! `tatarusctl`: operator tooling for TatarusGate.
//!
//! Exit codes: 0 success, 1 a verification failed, 2 usage or I/O error.

mod demo;
mod keys;

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tatarus_canon::Limits;
use tatarus_receipt::{
    ChainStart, GENESIS_HASH, KeyRing, chain_matches_checkpoint, verify_chain, verify_checkpoint,
};

#[derive(Parser)]
#[command(name = "tatarusctl", version, about = "TatarusGate operator tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Canonicalise JSON (RFC 8785) under a size profile; refuses duplicate
    /// keys, lone surrogates and unsafe integers.
    Canon {
        /// Input file, or `-` for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
        /// Size and depth limits to apply.
        #[arg(long, value_enum, default_value_t = Profile::McpRequest)]
        profile: Profile,
    },
    /// Compute pins.
    Pin {
        #[command(subcommand)]
        what: PinCommand,
    },
    /// Receipt chains.
    Receipts {
        #[command(subcommand)]
        what: ReceiptsCommand,
    },
    /// Run the Engine against built-in fakes and write a signed receipt chain,
    /// a checkpoint and the node's public key to a directory.
    Demo {
        /// Output directory (created if missing).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum PinCommand {
    /// Pin an MCP tool descriptor (`rfc8785-jcs-v2`).
    Tool {
        /// Descriptor JSON file, or `-` for stdin.
        #[arg(default_value = "-")]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum ReceiptsCommand {
    /// Verify a receipt chain segment: hashes, links, sequence and signatures.
    Verify {
        /// JSONL file of receipts.
        input: PathBuf,
        /// Trusted node public key(s): SPKI PEM files.
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Signed checkpoint the segment must match exactly.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Sequence number of the first receipt (default 0).
        #[arg(long, default_value_t = 0)]
        start_seq: u64,
        /// `prev_hash` of the first receipt (default: genesis).
        #[arg(long)]
        start_prev_hash: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Profile {
    McpRequest,
    McpResponse,
    A2aRequest,
    A2aResponse,
    LlmText,
    Control,
}

impl Profile {
    fn limits(self) -> Limits {
        match self {
            Self::McpRequest => Limits::MCP_REQUEST,
            Self::McpResponse => Limits::MCP_RESPONSE,
            Self::A2aRequest => Limits::A2A_REQUEST,
            Self::A2aResponse => Limits::A2A_RESPONSE,
            Self::LlmText => Limits::LLM_TEXT,
            Self::Control => Limits::CONTROL,
        }
    }
}

/// A command failure: message and exit code.
struct Failure(String, u8);

fn usage(msg: impl Into<String>) -> Failure {
    Failure(msg.into(), 2)
}

fn read_input(path: &Path, max: usize) -> Result<Vec<u8>, Failure> {
    let mut buf = Vec::new();
    // Read one byte past the limit so oversize input is refused by the
    // parser rather than silently truncated.
    let cap = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let result = if path.as_os_str() == "-" {
        std::io::stdin().take(cap).read_to_end(&mut buf)
    } else {
        std::fs::File::open(path).and_then(|f| f.take(cap).read_to_end(&mut buf))
    };
    result.map_err(|e| usage(format!("{}: {e}", path.display())))?;
    Ok(buf)
}

fn run(cli: Cli) -> Result<String, Failure> {
    match cli.command {
        Command::Canon { input, profile } => {
            let limits = profile.limits();
            let bytes = read_input(&input, limits.max_bytes)?;
            let out = tatarus_canon::canonicalize(&bytes, &limits)
                .map_err(|e| Failure(format!("refused: {e}"), 1))?;
            String::from_utf8(out).map_err(|_| Failure("non-UTF-8 output".into(), 1))
        }
        Command::Pin {
            what: PinCommand::Tool { input },
        } => {
            let limits = Limits::MCP_RESPONSE;
            let bytes = read_input(&input, limits.max_bytes)?;
            let pin = tatarus_pin::tool_pin_from_bytes(&bytes, &limits)
                .map_err(|e| Failure(format!("refused: {e}"), 1))?;
            Ok(format!("{} {}", pin.scheme, pin.digest.prefixed()))
        }
        Command::Receipts {
            what:
                ReceiptsCommand::Verify {
                    input,
                    keys,
                    checkpoint,
                    start_seq,
                    start_prev_hash,
                },
        } => {
            let mut ring = KeyRing::new();
            for path in &keys {
                ring.trust(keys::read_public_key_pem(path)?);
            }
            let text = std::fs::read_to_string(&input)
                .map_err(|e| usage(format!("{}: {e}", input.display())))?;
            let start = ChainStart {
                seq: start_seq,
                prev_hash: start_prev_hash.unwrap_or_else(|| GENESIS_HASH.to_owned()),
            };
            let report = verify_chain(&text, &ring, &start);
            let mut out = format!(
                "receipts: {}\nmerkle_root: {}\nlast_hash: {}\nsigners: {}",
                report.count,
                report.merkle_root.prefixed(),
                report.last_hash.as_deref().unwrap_or("-"),
                report.signers.iter().cloned().collect::<Vec<_>>().join(","),
            );
            if !report.verified() {
                out.push_str("\nFAILED:");
                for e in &report.errors {
                    out.push_str("\n  ");
                    out.push_str(e);
                }
                return Err(Failure(out, 1));
            }
            if let Some(path) = checkpoint {
                let cp_text = std::fs::read_to_string(&path)
                    .map_err(|e| usage(format!("{}: {e}", path.display())))?;
                let cp = verify_checkpoint(&cp_text, &ring)
                    .map_err(|e| Failure(format!("{out}\nFAILED: checkpoint: {e}"), 1))?;
                if !chain_matches_checkpoint(&report, &cp) {
                    return Err(Failure(
                        format!(
                            "{out}\nFAILED: chain does not match checkpoint (size {})",
                            cp.tree_size
                        ),
                        1,
                    ));
                }
                out.push_str("\ncheckpoint: matches");
            }
            out.push_str("\nverified");
            Ok(out)
        }
        Command::Demo { out } => demo::run(&out),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(Failure(msg, code)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
