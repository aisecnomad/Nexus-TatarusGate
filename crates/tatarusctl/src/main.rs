//! Operator commands for the local revocation and evidence rig.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the CLI emits command results on stdout and operator diagnostics on stderr"
)]

mod audit_capacity;
mod export;
mod network;
mod policy;
mod receipt_ledger;
mod reconcile;
mod stage;
mod transport;
mod watch;

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use tatarus_canon::{Limits, parse_as};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, SigningKey, random};
use tatarus_revocation_state::local_file;
use tatarus_revocation_state::receipt::{self, DecisionReceipt, Spool};
use tatarus_revocation_state::revocation::{
    Authority, AuthorityCapacity, EMERGENCY_RESERVE, Head, JournalBudget, Kill, KillRequest, Kind,
    Replica, Selector, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;
use tokio::io::BufReader;
use transport::{Endpoint, Frame};
use zeroize::Zeroizing;

const REVOCATION_CAPACITY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read every authenticated WAL replica and reconcile signed receipt chains.
    ReconcileWal(reconcile::Args),
    /// Read every authenticated WAL replica and list the records that verify. Signs nothing.
    ExportWal(export::Args),
    /// Stage read-only runtime files and optional time-bounded first-start journal bootstrap.
    StageRuntime(stage::StageArgs),
    /// Verify Unix sockets and optionally a local TCP listener for readiness.
    CheckSocket {
        #[arg(long = "path", required = true)]
        paths: Vec<PathBuf>,
        /// Require a TCP listener on 127.0.0.1 at this port.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        tcp_loopback_port: Option<u16>,
    },
    /// Print the verified AWS-LC module version and startup self-test status.
    #[cfg(feature = "fips")]
    FipsStatus,
    /// Generate a local Ed25519 keypair without overwriting files.
    InitKey {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Provision an empty revocation journal before the first start.
    InitJournal {
        #[arg(long)]
        journal: PathBuf,
    },
    /// Verify the local revocation journal and remove an incomplete final line.
    RepairJournal {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        cluster: String,
        /// Pinned public key of the revocation authority.
        #[arg(long)]
        key: PathBuf,
        /// Independently retained JSON head of this journal.
        #[arg(long)]
        checkpoint: PathBuf,
        /// Explicit retained-history plan shared by the authority and subscribers.
        #[arg(long)]
        journal_budget: Option<PathBuf>,
    },
    /// Start the revocation authority with a private Unix operator socket.
    Serve {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        cluster: String,
        /// Private key for revocation entries and operator acknowledgments.
        #[arg(long)]
        key: PathBuf,
        /// Distinct private key for freshness heartbeats.
        #[arg(long)]
        freshness_key: PathBuf,
        /// Require replay to include this independently retained JSON head.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Enable the optional read-only mTLS listener using a signed reader policy.
        #[arg(long)]
        network_config: Option<PathBuf>,
        /// Emit local monotonic timestamps for newly durable kill commits.
        #[arg(long)]
        drill_timing: bool,
        /// Explicit retained-history plan shared by the authority and subscribers.
        #[arg(long)]
        journal_budget: Option<PathBuf>,
    },
    /// Submit a tenant-scoped kill to a running authority.
    Kill {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        cluster: String,
        /// Pinned public key of the revocation authority.
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        selector: SelectorArgs,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        reason_code: String,
    },
    /// Watch push and pull feeds for a synthetic transaction's revocation state.
    Watch {
        #[arg(long, required_unless_present = "network_config")]
        dir: Option<PathBuf>,
        /// Watch a pinned mTLS authority using a workload SVID.
        #[arg(long, conflicts_with = "dir")]
        network_config: Option<PathBuf>,
        #[arg(long)]
        cluster: String,
        /// Pinned public key for revocation entries.
        #[arg(long)]
        key: PathBuf,
        /// Pinned public key for freshness heartbeats.
        #[arg(long)]
        freshness_key: PathBuf,
        #[command(flatten)]
        selector: SelectorArgs,
        /// Wait for replay of this independently retained JSON head before passing the gate.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Timestamp gate observations for the same-host kill drill.
        #[arg(long)]
        drill_timing: bool,
        /// Explicit retained-history plan shared by the authority and subscribers.
        #[arg(long)]
        journal_budget: Option<PathBuf>,
    },
    /// Print a verified revocation head for retention outside the journal.
    RevocationCheckpoint {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        cluster: String,
        /// Pinned public key for revocation entries.
        #[arg(long)]
        key: PathBuf,
        /// Pinned public key for freshness heartbeats.
        #[arg(long)]
        freshness_key: PathBuf,
        /// Require the stream to include the previous independently retained head.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        /// Check that this tatarusctl authority has room for this many new operator kills.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        require_free_slots: Option<u64>,
        /// Explicit retained-history plan shared by the authority and subscribers.
        #[arg(long)]
        journal_budget: Option<PathBuf>,
    },
    /// Append a JSON decision receipt from a local file.
    ReceiptAppend {
        #[arg(long)]
        spool: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        input: PathBuf,
        /// Require this independently retained receipt head before appending.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Verify a local spool against the pinned public key and optional retained head.
    ReceiptVerify {
        #[arg(long)]
        spool: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        expected_head: Option<PathBuf>,
    },
    /// Policy bundle administration commands (`rollback`, `verify`).
    Policy {
        #[command(subcommand)]
        action: policy::PolicyCommand,
    },
    /// Authenticated local Unix-socket Audit Ledger receiver (`serve`, `export`, `verify`).
    ReceiptLedger {
        #[command(subcommand)]
        action: receipt_ledger::Subcommand,
    },
}

#[derive(Clone, clap::Args)]
struct SelectorArgs {
    #[arg(long)]
    tenant: String,
    #[arg(long)]
    kind: SelectorKind,
    /// The identifier, spelled as its kind is: a tenant namespace, a `del-`
    /// transaction, a SPIFFE ID for a workload, a pod UID for an instance, a
    /// `usr_` handle or SPIFFE ID for a user, a backend name, or
    /// `<backend>/<tool>` for a tool.
    #[arg(long)]
    value: String,
}

#[derive(Clone, ValueEnum)]
enum SelectorKind {
    Tenant,
    Transaction,
    Workload,
    Instance,
    User,
    LogicalAgent,
    Tool,
    Backend,
}

impl From<SelectorArgs> for Selector {
    fn from(args: SelectorArgs) -> Self {
        let kind = match args.kind {
            SelectorKind::Tenant => Kind::Tenant,
            SelectorKind::Transaction => Kind::Transaction,
            SelectorKind::Workload => Kind::Workload,
            SelectorKind::Instance => Kind::Instance,
            SelectorKind::User => Kind::User,
            SelectorKind::LogicalAgent => Kind::LogicalAgent,
            SelectorKind::Tool => Kind::Tool,
            SelectorKind::Backend => Kind::Backend,
        };
        Self {
            tenant: args.tenant,
            kind,
            value: args.value,
        }
    }
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn signing_key(path: &Path) -> Result<SigningKey> {
    let mut file = local_file::open_trusted_read(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.permissions().mode() & 0o077 == 0 && metadata.nlink() == 1 && metadata.len() == 32,
        "signing key must be a private 32-byte file with one filesystem link"
    );
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(bytes.as_mut())?;
    Ok(signing_key_from_seed(&bytes)?)
}

fn verifying_key(path: &Path) -> Result<PublicKey> {
    let file = local_file::open_trusted_read(path)?;
    let mut bytes = Vec::new();
    file.take(33).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == 32, "public key must be 32 bytes");
    Ok(PublicKey::from_bytes(SignatureAlgorithm::Ed25519, &bytes)?)
}

fn read_json<T: serde::de::DeserializeOwned>(file: File) -> Result<T> {
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 8192, "JSON input exceeds 8 KiB");
    let limits = Limits {
        max_bytes: 8192,
        ..Limits::DEFAULT
    };
    Ok(parse_as(&bytes, &limits)?)
}

fn read_checkpoint<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    read_json(local_file::open_trusted_read(path)?)
}

fn read_journal_budget(path: Option<&Path>) -> Result<JournalBudget> {
    path.map(read_checkpoint::<JournalBudget>)
        .transpose()?
        .unwrap_or_default()
        .validate()
}

async fn capture_checkpoint(dir: &Path, mut replica: Replica) -> Result<Head> {
    let mut io = transport::subscribe(dir, replica.head()).await?;
    loop {
        match transport::read(&mut io).await? {
            Frame::Entry(entry) => replica.apply_entry(&entry)?,
            Frame::Heartbeat(heartbeat) => {
                replica.apply_heartbeat(&heartbeat, unix_ms()?, Instant::now())?;
                return Ok(replica.head().clone());
            }
            Frame::Rejected | Frame::More | Frame::Committed(_) => {
                bail!("unexpected message on subscription")
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(feature = "fips")]
    {
        tatarus_crypto::fips::verify_startup()?;
        ensure!(
            tatarus_net::tls::fips_provider_enabled(),
            "TatarusGate TLS provider did not start in FIPS mode"
        );
    }
    match Args::parse().command {
        #[cfg(feature = "fips")]
        Command::FipsStatus => {
            println!(
                "AWS-LC FIPS {} startup checks passed",
                tatarus_crypto::fips::MODULE_VERSION
            );
        }
        Command::InitKey { secret, public } => {
            ensure!(
                !secret.exists() && !public.exists() && secret != public,
                "key paths must be distinct and unused"
            );
            let mut seed = Zeroizing::new([0; 32]);
            random::fill(seed.as_mut()).context("OS entropy unavailable")?;
            let key = signing_key_from_seed(&seed)?;
            write_new(&secret, seed.as_ref()).context("write private signing key")?;
            write_new(&public, key.public_key().as_bytes()).context("write verification key")?;
        }
        Command::InitJournal { journal } => Authority::initialize(&journal)?,
        Command::RepairJournal {
            journal,
            cluster,
            key,
            checkpoint,
            journal_budget,
        } => {
            let budget = read_journal_budget(journal_budget.as_deref())?;
            let checkpoint = read_checkpoint(&checkpoint)?;
            let repair = Authority::repair_torn_tail_with_budget(
                &journal,
                &cluster,
                &verifying_key(&key)?,
                &checkpoint,
                budget,
            )?;
            println!("{}", serde_json::to_string(&repair)?);
        }
        Command::Serve {
            dir,
            journal,
            cluster,
            key,
            freshness_key,
            checkpoint,
            network_config,
            drill_timing,
            journal_budget,
        } => {
            let capacity = if let Some(path) = journal_budget.as_deref() {
                let budget = read_journal_budget(Some(path))?;
                let operator_reserve = budget
                    .max_entries
                    .saturating_sub(AuthorityCapacity::DEFAULT.automated_pool_limit())
                    .max(EMERGENCY_RESERVE.min(budget.max_entries));
                let automated_cap = AuthorityCapacity::DEFAULT
                    .per_tenant_automated_cap
                    .min(budget.max_entries.saturating_sub(operator_reserve));
                AuthorityCapacity::with_budget(budget, operator_reserve, automated_cap)?
            } else {
                AuthorityCapacity::DEFAULT
            };
            let checkpoint: Option<Head> =
                checkpoint.as_deref().map(read_checkpoint).transpose()?;
            let authority = Authority::open_with_checkpoint_and_capacity(
                &journal,
                &cluster,
                signing_key(&key)?,
                signing_key(&freshness_key).context("load freshness signing key")?,
                checkpoint.as_ref(),
                capacity,
            )?;
            transport::serve(
                &dir,
                authority,
                drill_timing,
                network_config.as_deref(),
                &cluster,
            )
            .await?;
        }
        Command::Kill {
            dir,
            cluster,
            key,
            selector,
            owner,
            reason_code,
        } => {
            // The authority refuses a value that is not an identifier of its
            // kind. Saying so here, before anything is sent, names the fault
            // where the operator can see it. A kill is permanent.
            let selector = Selector::from(selector);
            selector
                .check_readable()
                .context("the selector cannot be admitted")?;
            let key = verifying_key(&key)?;
            let challenge = random::random_array().context("OS entropy unavailable")?;
            let request = KillRequest {
                cluster,
                authority_key: key
                    .as_bytes()
                    .try_into()
                    .context("invalid Ed25519 key length")?,
                kill: Kill::operator(selector, owner, reason_code),
                challenge,
            };
            let mut io = BufReader::new(transport::connect(&dir, Endpoint::Operator).await?);
            transport::write(io.get_mut(), &request).await?;
            let Frame::Committed(acknowledgment) = transport::read(&mut io).await? else {
                bail!("authority did not acknowledge a commit");
            };
            let record = acknowledgment.verify(&request, &key)?;
            println!("{}", serde_json::to_string(&record)?);
        }
        Command::Watch {
            dir,
            network_config,
            cluster,
            key,
            freshness_key,
            selector,
            checkpoint,
            drill_timing,
            journal_budget,
        } => {
            let checkpoint = checkpoint.as_deref().map(read_checkpoint).transpose()?;
            let client = match network_config.as_deref() {
                Some(config) => Some(network::client(config).await?),
                None => None,
            };
            let source = match (dir.as_deref(), client.as_ref()) {
                (Some(dir), None) => watch::Source::Unix(dir),
                (None, Some(client)) => watch::Source::Network(client),
                _ => bail!("choose one revocation authority transport"),
            };
            watch::run_with_budget(
                source,
                &cluster,
                verifying_key(&key)?,
                verifying_key(&freshness_key).context("load freshness verification key")?,
                selector.into(),
                checkpoint,
                drill_timing,
                read_journal_budget(journal_budget.as_deref())?,
            )
            .await?;
        }
        Command::RevocationCheckpoint {
            dir,
            cluster,
            key,
            freshness_key,
            checkpoint,
            require_free_slots,
            journal_budget,
        } => {
            let budget = read_journal_budget(journal_budget.as_deref())?;
            let capacity = u64::try_from(budget.max_entries)?;
            let automated_pool = u64::try_from(
                AuthorityCapacity::DEFAULT
                    .automated_pool_limit()
                    .min(budget.max_entries),
            )?;
            let emergency_reserve = u64::try_from(EMERGENCY_RESERVE)?;
            if let Some(required) = require_free_slots {
                ensure!(
                    required <= capacity,
                    "revocation plan requires {required} free journal slots, but tatarusctl serve holds at most {capacity} records"
                );
            }
            let checkpoint = checkpoint.as_deref().map(read_checkpoint).transpose()?;
            let replica = Replica::with_checkpoint_and_budget(
                &cluster,
                verifying_key(&key)?,
                verifying_key(&freshness_key).context("load freshness verification key")?,
                checkpoint,
                budget,
            )?;
            let capture = capture_checkpoint(&dir, replica);
            let head = if require_free_slots.is_some() {
                tokio::time::timeout(REVOCATION_CAPACITY_TIMEOUT, capture)
                    .await
                    .context("revocation capacity preflight timed out")??
            } else {
                capture.await?
            };
            if let Some(required) = require_free_slots {
                let free = capacity.saturating_sub(head.sequence);
                let conservative_drill_slots = free
                    .saturating_sub(automated_pool)
                    .saturating_sub(emergency_reserve);
                ensure!(
                    required <= free,
                    "revocation plan requires {required} free journal slots, but only {free} remain at verified sequence {}",
                    head.sequence
                );
                println!(
                    "{}",
                    serde_json::json!({
                        "head": head,
                        "capacity": capacity,
                        "free_slots": free,
                        "required_free_slots": required,
                        "automated_pool": automated_pool,
                        "emergency_reserve": emergency_reserve,
                        "conservative_drill_slots": conservative_drill_slots,
                    })
                );
            } else {
                ensure!(head.sequence > 0, "journal has no revocation entries");
                println!("{}", serde_json::to_string(&head)?);
            }
        }
        Command::ReceiptAppend {
            spool,
            node,
            key,
            input,
            checkpoint,
        } => {
            let entry: DecisionReceipt = read_json(local_file::open_read(&input)?)?;
            let checkpoint: Option<receipt::Head> =
                checkpoint.as_deref().map(read_checkpoint).transpose()?;
            let record = Spool::open_with_checkpoint(
                &spool,
                &node,
                signing_key(&key)?,
                checkpoint.as_ref(),
            )?
            .append(entry)?;
            let head = receipt::Head {
                sequence: record.body.sequence,
                hash: Some(record.hash),
            };
            println!("{}", serde_json::to_string(&head)?);
        }
        Command::ReceiptVerify {
            spool,
            node,
            key,
            expected_head,
        } => {
            let expected: Option<receipt::Head> =
                expected_head.as_deref().map(read_checkpoint).transpose()?;
            let head = receipt::verify(&spool, &node, &verifying_key(&key)?, expected.as_ref())?;
            println!("{}", serde_json::to_string(&head)?);
        }
        Command::Policy { action } => policy::run(action)?,
        Command::ReceiptLedger { action } => receipt_ledger::run(action).await?,
        Command::ReconcileWal(args) => reconcile::run(args).await?,
        Command::ExportWal(args) => export::run(args).await?,
        Command::StageRuntime(args) => stage::run_stage(args)?,
        Command::CheckSocket {
            paths,
            tcp_loopback_port,
        } => {
            for path in paths {
                stage::check_socket(&path)?;
            }
            if let Some(port) = tcp_loopback_port {
                stage::check_tcp_loopback(port)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn check_socket_requires_paths_and_keeps_each_one() {
        let args = Args::try_parse_from([
            "tatarusctl",
            "check-socket",
            "--path",
            "/run/opa.sock",
            "--path",
            "/run/ledger.sock",
            "--tcp-loopback-port",
            "9443",
        ])
        .unwrap();
        let Command::CheckSocket {
            paths,
            tcp_loopback_port,
        } = args.command
        else {
            panic!("expected check-socket");
        };
        assert_eq!(
            paths,
            [
                PathBuf::from("/run/opa.sock"),
                PathBuf::from("/run/ledger.sock")
            ]
        );
        assert_eq!(tcp_loopback_port, Some(9443));
        assert!(Args::try_parse_from(["tatarusctl", "check-socket"]).is_err());
    }
}
