#![forbid(unsafe_code)]

mod transport;

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use nexus_tatarusgate::local_file;
use nexus_tatarusgate::receipt::{self, DecisionReceipt, Spool};
use nexus_tatarusgate::revocation::{
    Authority, Block, Head, Kill, KillRequest, Kind, Operation, Replica, Selector, unix_ms,
};
use tokio::io::BufReader;
use tokio::net::UnixStream;
use transport::{Frame, Subscribe};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about, version)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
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
    /// Start the single-host revocation authority on private Unix sockets.
    Serve {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        cluster: String,
        #[arg(long)]
        key: PathBuf,
        /// Require replay to include this independently retained JSON head.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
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
    /// Subscribe and evaluate the revocation gate for a synthetic transaction.
    Watch {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        cluster: String,
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        selector: SelectorArgs,
        /// Wait for replay of this independently retained JSON head before passing the gate.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
    },
    /// Print a verified revocation head for retention outside the journal.
    RevocationCheckpoint {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        cluster: String,
        #[arg(long)]
        key: PathBuf,
        /// Require the stream to include the previous independently retained head.
        #[arg(long)]
        checkpoint: Option<PathBuf>,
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
}

#[derive(Clone, clap::Args)]
struct SelectorArgs {
    #[arg(long)]
    tenant: String,
    #[arg(long)]
    kind: SelectorKind,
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

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn signing_key(path: &Path) -> Result<SigningKey> {
    let mut file = local_file::open_read(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.permissions().mode() & 0o077 == 0 && metadata.nlink() == 1 && metadata.len() == 32,
        "signing key must be a private 32-byte file with one filesystem link"
    );
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(bytes.as_mut())?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn verifying_key(path: &Path) -> Result<VerifyingKey> {
    let file = local_file::open_read(path)?;
    let mut bytes = Vec::new();
    file.take(33).read_to_end(&mut bytes)?;
    let bytes = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&bytes)?)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let mut bytes = Vec::new();
    local_file::open_read(path)?
        .take(8193)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 8192, "JSON input exceeds 8 KiB");
    Ok(serde_json::from_slice(&bytes)?)
}

async fn subscribe(dir: &Path, head: &Head) -> Result<BufReader<UnixStream>> {
    let mut io = BufReader::new(transport::connect(dir, false).await?);
    transport::write(io.get_mut(), &Subscribe::from(head)).await?;
    Ok(io)
}

async fn capture_checkpoint(dir: &Path, mut replica: Replica) -> Result<Head> {
    let mut io = subscribe(dir, replica.head()).await?;
    loop {
        match transport::read(&mut io).await? {
            Frame::Entry(entry) => replica.apply_entry(&entry)?,
            Frame::Heartbeat(heartbeat) => {
                replica.apply_heartbeat(&heartbeat, unix_ms()?, Instant::now())?;
                ensure!(
                    replica.head().sequence > 0,
                    "journal has no revocation entries"
                );
                return Ok(replica.head().clone());
            }
            _ => bail!("unexpected message on subscription"),
        }
    }
}

async fn watch(
    dir: &Path,
    cluster: &str,
    key: VerifyingKey,
    selector: Selector,
    checkpoint: Option<Head>,
) -> Result<()> {
    let mut replica = Replica::with_checkpoint(cluster, key, checkpoint)?;
    let mut previous = None;
    loop {
        let error = watch_stream(dir, &mut replica, &selector, &mut previous).await;
        replica.require_fresh_heartbeat();
        report_status(&replica, &selector, &mut previous);
        if let Err(error) = error {
            eprintln!("revocation stream disconnected: {error}");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn watch_stream(
    dir: &Path,
    replica: &mut Replica,
    selector: &Selector,
    previous: &mut Option<&'static str>,
) -> Result<()> {
    let mut io = subscribe(dir, replica.head()).await?;
    loop {
        match transport::read(&mut io).await? {
            Frame::Entry(entry) => replica.apply_entry(&entry)?,
            Frame::Heartbeat(heartbeat) => {
                replica.apply_heartbeat(&heartbeat, unix_ms()?, Instant::now())?;
            }
            Frame::Rejected => bail!("authority rejected the verified resume head"),
            _ => bail!("unexpected message on subscription"),
        }
        report_status(replica, selector, previous);
    }
}

fn report_status(replica: &Replica, selector: &Selector, previous: &mut Option<&'static str>) {
    let status = match replica.check(
        std::slice::from_ref(selector),
        Operation::HighImpact,
        true,
        Instant::now(),
    ) {
        Ok(()) => "clear",
        Err(Block::Revoked) => "revoked",
        Err(Block::Unavailable) => "unavailable",
    };
    if *previous != Some(status) {
        println!(
            "{}",
            serde_json::json!({ "status": status, "head": replica.head() })
        );
        *previous = Some(status);
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::InitKey { secret, public } => {
            ensure!(
                !secret.exists() && !public.exists() && secret != public,
                "key paths must be distinct and unused"
            );
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(seed.as_mut())
                .map_err(|error| anyhow::anyhow!("OS entropy unavailable: {error}"))?;
            let key = SigningKey::from_bytes(&seed);
            write_new(&secret, seed.as_ref()).context("write private signing key")?;
            write_new(&public, key.verifying_key().as_bytes()).context("write verification key")?;
        }
        Command::InitJournal { journal } => Authority::initialize(&journal)?,
        Command::Serve {
            dir,
            journal,
            cluster,
            key,
            checkpoint,
        } => {
            let checkpoint: Option<Head> = checkpoint.as_deref().map(read_json).transpose()?;
            let authority = Authority::open_with_checkpoint(
                &journal,
                &cluster,
                signing_key(&key)?,
                checkpoint.as_ref(),
            )?;
            transport::serve(&dir, authority).await?;
        }
        Command::Kill {
            dir,
            cluster,
            key,
            selector,
            owner,
            reason_code,
        } => {
            let key = verifying_key(&key)?;
            ensure!(!key.is_weak(), "weak revocation verification key");
            let mut challenge = [0; 32];
            getrandom::fill(&mut challenge)
                .map_err(|error| anyhow::anyhow!("OS entropy unavailable: {error}"))?;
            let request = KillRequest {
                cluster,
                authority_key: key.to_bytes(),
                kill: Kill {
                    selector: selector.into(),
                    owner,
                    reason_code,
                },
                challenge,
            };
            let mut io = BufReader::new(transport::connect(&dir, true).await?);
            transport::write(io.get_mut(), &request).await?;
            let Frame::Committed(acknowledgment) = transport::read(&mut io).await? else {
                bail!("authority did not acknowledge a commit");
            };
            let record = acknowledgment.verify(&request, &key)?;
            println!("{}", serde_json::to_string(&record)?);
        }
        Command::Watch {
            dir,
            cluster,
            key,
            selector,
            checkpoint,
        } => {
            let checkpoint = checkpoint.as_deref().map(read_json).transpose()?;
            watch(
                &dir,
                &cluster,
                verifying_key(&key)?,
                selector.into(),
                checkpoint,
            )
            .await?;
        }
        Command::RevocationCheckpoint {
            dir,
            cluster,
            key,
            checkpoint,
        } => {
            let checkpoint = checkpoint.as_deref().map(read_json).transpose()?;
            let replica = Replica::with_checkpoint(&cluster, verifying_key(&key)?, checkpoint)?;
            let head = capture_checkpoint(&dir, replica).await?;
            println!("{}", serde_json::to_string(&head)?);
        }
        Command::ReceiptAppend {
            spool,
            node,
            key,
            input,
            checkpoint,
        } => {
            let entry: DecisionReceipt = read_json(&input)?;
            let checkpoint: Option<receipt::Head> =
                checkpoint.as_deref().map(read_json).transpose()?;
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
                expected_head.as_deref().map(read_json).transpose()?;
            let head = receipt::verify(&spool, &node, &verifying_key(&key)?, expected.as_ref())?;
            println!("{}", serde_json::to_string(&head)?);
        }
    }
    Ok(())
}
