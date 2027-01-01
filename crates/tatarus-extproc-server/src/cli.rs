//! Command-line arguments, audit key source selection, and address/replication parsers
//! for the `tatarus-extproc-server` binary.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use tatarus_core::SpiffeId;
use tatarus_extproc_server::files::load_node_and_audit_signer;
use tatarus_net::Address;
use tatarus_wal::{ReplicaSpec, Replication};

#[derive(Parser)]
#[command(about, version)]
pub(super) struct Args {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Answer Envoy's external authorizer and external processor.
    Serve(Box<ServeArgs>),
    /// Run the separate durable receipt-ledger process on a peer-checked Unix socket.
    AuditLedger(tatarus_extproc_server::audit_receiver::Args),
}

/// Keep the selected key source constant through every SIGHUP.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub(super) struct NodeKeyArgs {
    /// Owner-private raw 32-byte Ed25519 seed for evaluation custody.
    #[arg(long)]
    node_key: Option<PathBuf>,
    /// Trusted JSON settings for an Ed25519 WAL key on a hardware token.
    #[arg(long)]
    node_pkcs11: Option<PathBuf>,
}

impl NodeKeyArgs {
    pub(super) fn load(
        &self,
        chain: &Path,
        roots: &tatarus_trust::TrustRoots,
        now: tatarus_core::UnixMillis,
    ) -> Result<(tatarus_wal::NodeSigner, Arc<dyn tatarus_crypto::Signer>)> {
        match (&self.node_key, &self.node_pkcs11) {
            (Some(file), None) => Ok(load_node_and_audit_signer(file, chain, roots, now)?),
            (None, Some(config)) => {
                tatarus_tokend::config::load_hardware_node_signer(config, chain, roots, now)
            }
            _ => bail!("select exactly one node audit key source"),
        }
    }
}

#[derive(clap::Args)]
pub(super) struct ServeArgs {
    /// Trusted directory with one independently authorized annotation and three public pins.
    /// A task alone cannot approve a write.
    #[arg(long)]
    pub(super) annotation_task: Option<PathBuf>,
    /// Private directory with grant.json and request.json for the same signed task.
    #[arg(
        long,
        requires_all = ["annotation_task", "approval_origin", "approval_rp_id", "security_adapters"],
        conflicts_with = "evaluation_adapters"
    )]
    pub(super) annotation_authority: Option<PathBuf>,
    /// Independently pinned HTTPS origin for WebAuthn task-grant verification.
    #[arg(long, requires = "approval_rp_id")]
    pub(super) approval_origin: Option<String>,
    /// Exact relying-party host for `--approval-origin`.
    #[arg(long, requires = "approval_origin")]
    pub(super) approval_rp_id: Option<String>,
    /// Opt-in dedicated mutual-TLS listener for the deployed multi-pod
    /// write-authority control plane (`POST /v1/task-grants`,
    /// `POST /v1/write-ceremonies`, `POST /v1/write-ceremonies/{id}/commit`).
    /// Must be distinct from `--listen` and mutually exclusive with
    /// `--engineering-approval-pilot`. With `--security-adapters`, configure
    /// either `--grant-counter-dir` or `--grant-counter-postgres`.
    #[arg(
        long,
        conflicts_with = "engineering_approval_pilot",
        requires_all = [
            "approval_desk_address",
            "approval_origin",
            "approval_rp_id",
            "task_grant_caller",
            "write_ceremony_caller",
        ]
    )]
    pub(super) write_authority_listen: Option<SocketAddr>,
    /// The Token Service's hosted Approval Desk endpoint (`tokend:8444`), as
    /// `host:port`. Must prove `--token-service` and be distinct from
    /// `--token-service-address`.
    #[arg(long, requires = "write_authority_listen")]
    pub(super) approval_desk_address: Option<String>,
    /// SPIFFE ID allowed to call `POST /v1/task-grants` on
    /// `--write-authority-listen`. Repeat for each issuer workload.
    #[arg(long = "task-grant-caller", requires = "write_authority_listen")]
    pub(super) task_grant_caller: Vec<String>,
    /// SPIFFE ID allowed to call `POST /v1/write-ceremonies` and
    /// `POST /v1/write-ceremonies/{id}/commit` on `--write-authority-listen`.
    /// Repeat for each calling agent workload.
    #[arg(long = "write-ceremony-caller", requires = "write_authority_listen")]
    pub(super) write_ceremony_caller: Vec<String>,
    /// Isolated engineering only. Share process authority with the Token
    /// Service for one supervised annotation. Use an absolute private
    /// directory path. Both listeners default to loopback-only admission
    /// unless the test Pod listener is enabled.
    #[arg(long, requires_all = ["annotation_authority", "refresh_working_certificates",
        "envoy_client_certificate_chain", "envoy_client_private_key", "security_adapters"],
        conflicts_with = "evaluation_adapters")]
    pub(super) engineering_approval_pilot: Option<PathBuf>,
    /// Pre-provisioned private directory for single-host durable task-grant
    /// cumulative counters (`GrantJournal`). Mutually exclusive with
    /// `--grant-counter-postgres`.
    #[arg(long, conflicts_with = "grant_counter_postgres")]
    pub(super) grant_counter_dir: Option<PathBuf>,
    /// Private persistent directory for single-instance budget, behavior and
    /// open-operation accounting. Required with --security-adapters.
    #[arg(long)]
    pub(super) accounting_dir: Option<PathBuf>,
    /// Create the first accounting snapshot once. Refuses an existing marker;
    /// subsequent starts must omit this flag and resume the same directory.
    #[arg(long, requires = "accounting_dir")]
    pub(super) initialize_accounting: bool,
    /// Private JSON configuration for a multi-host transactional PostgreSQL
    /// task-grant counter (`tatarus_proof.debit_grant`). Mutually exclusive
    /// with `--grant-counter-dir`.
    #[arg(long, conflicts_with = "grant_counter_dir")]
    pub(super) grant_counter_postgres: Option<PathBuf>,
    /// Test-environment only (ADR 0035). Permit the approval pilot to listen
    /// on a Pod address while the embedded Token Service stays on loopback.
    #[arg(long, requires = "engineering_approval_pilot")]
    pub(super) test_environment_approval_listen: bool,
    /// Test-environment only (ADR 0035). Accept evaluation custody for the
    /// approved write. Production still refuses that custody.
    #[arg(long, requires = "engineering_approval_pilot")]
    pub(super) test_environment_evaluation_custody: bool,
    /// The address to accept Envoy on.
    #[arg(long, default_value = "0.0.0.0:9443")]
    pub(super) listen: SocketAddr,
    /// This workload's certificate chain, leaf first.
    #[arg(long)]
    pub(super) certificate_chain: PathBuf,
    /// This workload's private key. Group and others must have no access.
    #[arg(long)]
    pub(super) private_key: PathBuf,
    /// Public certificate chain Envoy presents to the connector.
    ///
    /// Recommended (keyless) mode: pass together with `--keyless-egress-binding`
    /// (and WITHOUT `--envoy-client-private-key`). The processor authenticates to
    /// the Token Service using its own SVID and forwards Envoy's verified public
    /// certificate chain so exchanged tokens (`cnf.x5t#S256`) bind to Envoy without
    /// sharing Envoy's private key across pods. Both the processor and Envoy must
    /// be listed in the Token Service's `forwarding_gateways` entry catalog.
    ///
    /// Legacy mode: pass together with `--envoy-client-private-key` to present Envoy's
    /// key pair directly during token exchange.
    #[arg(
        long,
        visible_alias = "sender-certificate-chain",
        requires = "envoy_client_binding"
    )]
    pub(super) envoy_client_certificate_chain: Option<PathBuf>,
    /// Legacy private key for `--envoy-client-certificate-chain`. Group and others
    /// must have no access. It must name a different SPIFFE ID from this server.
    /// Prefer `--keyless-egress-binding` to avoid sharing Envoy's private key across pods.
    #[arg(
        long,
        visible_alias = "sender-private-key",
        requires = "envoy_client_certificate_chain",
        group = "envoy_client_binding"
    )]
    pub(super) envoy_client_private_key: Option<PathBuf>,
    /// Opt in to keyless cross-pod egress binding: authenticate to the Token Service
    /// with this processor's own SVID and bind child tokens (`cnf.x5t#S256`) to the
    /// public certificate chain at `--envoy-client-certificate-chain` without mounting
    /// Envoy's private key. Mutually exclusive with `--envoy-client-private-key`.
    #[arg(
        long,
        requires = "envoy_client_certificate_chain",
        group = "envoy_client_binding"
    )]
    pub(super) keyless_egress_binding: bool,
    /// Optional trust bundle for the legacy separated forwarding client. Defaults to the workload bundle.
    #[arg(long, requires = "envoy_client_private_key")]
    pub(super) sender_trust_bundle: Option<PathBuf>,
    /// Check the enrolled sender identity against the configured SPIFFE ID.
    #[arg(long, requires = "envoy_client_certificate_chain")]
    pub(super) sender_identity: Option<String>,
    /// The trust bundle peers are verified against.
    #[arg(long)]
    pub(super) trust_bundle: PathBuf,
    /// The trust domain of this deployment.
    #[arg(long)]
    pub(super) trust_domain: String,
    /// The SPIFFE ID of an Envoy instance that may consult this server.
    /// Repeat it for each instance. Its certificate must name its pod.
    #[arg(long = "envoy", required = true)]
    pub(super) envoys: Vec<String>,
    /// The Token Service's issuer URI.
    #[arg(long)]
    pub(super) issuer: String,
    /// The Token Service's SPIFFE ID, which certifies the working keys.
    #[arg(long)]
    pub(super) token_service: String,
    /// The Token Service's exchange endpoint, as host:port. It must prove
    /// the SPIFFE ID in `--token-service`.
    #[arg(long)]
    pub(super) token_service_address: String,
    /// Fetch current signing certificates over pinned mTLS before listening,
    /// then refresh every five seconds. Failed refreshes retain only the old
    /// certificates, whose original validity windows are still enforced.
    #[arg(long)]
    pub(super) refresh_working_certificates: bool,
    /// How long one token exchange may take, in milliseconds. The
    /// architecture gives the Token Service 250 ms; after it the call is
    /// refused with 503.
    #[arg(long, default_value_t = 250)]
    pub(super) exchange_deadline_ms: u64,
    /// Maximum time to obtain a complete authenticated MCP tool list, in milliseconds.
    #[arg(long, default_value_t = 250)]
    pub(super) inventory_deadline_ms: u64,
    /// The signed trust-roots document.
    #[arg(long)]
    pub(super) trust_roots: PathBuf,
    /// The SHA-256 the trust-roots document must have, 64 hex characters.
    #[arg(long)]
    pub(super) trust_roots_sha256: String,
    /// The signed Registry.
    #[arg(long)]
    pub(super) registry: PathBuf,
    /// The Token Service's published working certificates: a JSON array of
    /// DSSE envelopes.
    #[arg(long)]
    pub(super) working_certificates: PathBuf,
    /// The signed platform policy bundle.
    #[arg(long)]
    pub(super) policy_bundle: PathBuf,
    /// A directory that only this user can write and that survives a
    /// restart. Holds the version guards, policy floor and outcome journal.
    #[arg(long)]
    pub(super) state_dir: PathBuf,
    /// The revocation authority's distribution service, as host:port.
    #[arg(long)]
    pub(super) revocation_authority: String,
    /// The SPIFFE ID the revocation authority must prove.
    #[arg(long)]
    pub(super) revocation_authority_id: String,
    /// The revocation cluster the authority signs for.
    #[arg(long)]
    pub(super) revocation_cluster: String,
    /// The authority's entry-signing public key: a raw 32-byte Ed25519 key.
    #[arg(long)]
    pub(super) revocation_entry_key: PathBuf,
    /// The authority's heartbeat-signing public key: a raw 32-byte Ed25519
    /// key.
    #[arg(long)]
    pub(super) revocation_freshness_key: PathBuf,
    /// Optional owner-controlled JSON history plan, shared with the revocation authority.
    #[arg(long)]
    pub(super) revocation_journal_budget: Option<PathBuf>,
    /// A write-ahead log replica, as host:port=SPIFFE-ID. Repeat it for each
    /// replica.
    #[arg(long = "wal-replica", required = true)]
    pub(super) wal_replicas: Vec<String>,
    /// How many replicas must acknowledge a record. Defaults to a strict
    /// majority.
    #[arg(long)]
    pub(super) wal_quorum: Option<usize>,
    /// How long one write to the replicas may take, in milliseconds.
    #[arg(long, default_value_t = 15)]
    pub(super) wal_deadline_ms: u64,
    /// How long a call waits for its intent to be durable, in milliseconds.
    #[arg(long, default_value_t = 1_000)]
    pub(super) intent_wait_ms: u64,
    #[command(flatten)]
    pub(super) node_key: NodeKeyArgs,
    /// The chain that certifies the node's audit key, as JSON.
    #[arg(long)]
    pub(super) node_chain: PathBuf,
    /// Envoy's `message_timeout` for the route's external processor, in
    /// milliseconds. Each call's intent records it as the call's deadline,
    /// so it must be the value in Envoy's configuration.
    #[arg(long)]
    pub(super) message_timeout_ms: u64,
    /// The budget units a call reserves before the Engine settles it.
    #[arg(long, default_value_t = 1)]
    pub(super) estimated_units: u64,
    /// How many calls may be between `Check` and the end of their request
    /// path at once.
    #[arg(long, default_value_t = 256)]
    pub(super) max_in_flight: usize,
    /// How many of those calls one tenant may have. A tenant is the namespace
    /// in the caller's SPIFFE ID. Defaults to a quarter of `--max-in-flight`,
    /// rounded up.
    #[arg(long)]
    pub(super) max_in_flight_per_tenant: Option<usize>,
    /// How many of a tenant's calls one delegation tree may have. Defaults to
    /// 16, or to the tenant's limit if that is lower.
    #[arg(long)]
    pub(super) max_in_flight_per_tree: Option<usize>,
    /// JSON file that arms the OPA advisor, relationship gate, receipt spool
    /// and vault broker. The process does not listen without it unless
    /// `--evaluation-adapters` is set.
    #[arg(long)]
    pub(super) security_adapters: Option<PathBuf>,
    /// Evaluation only: start without those adapters. Refused together with
    /// `--security-adapters`.
    #[arg(long)]
    pub(super) evaluation_adapters: bool,
    /// Test environment only. Report two decision hashes from one released
    /// tool list for publication replay. Requires evaluation trust roots.
    #[arg(
        long,
        requires = "evaluation_adapters",
        conflicts_with = "security_adapters"
    )]
    pub(super) test_environment_publication_check: bool,
    /// Access-document version the WAL quorum must acknowledge. Required
    /// when more than one replica is configured.
    #[arg(long)]
    pub(super) wal_access_version: Option<u64>,
    /// SHA-256 of that access document, 64 hex characters. Required with
    /// `--wal-access-version`.
    #[arg(long)]
    pub(super) wal_access_sha256: Option<String>,
}

/// Builds the replication from `host:port=SPIFFE-ID` arguments.
pub(super) fn replication(replicas: &[String], quorum: Option<usize>) -> Result<Replication> {
    let specs = replicas
        .iter()
        .map(|replica| {
            let (address, identity) = replica
                .split_once('=')
                .with_context(|| format!("--wal-replica {replica} is not host:port=SPIFFE-ID"))?;
            Ok(ReplicaSpec {
                address: parse_address(address)
                    .with_context(|| format!("--wal-replica {replica}"))?,
                identity: SpiffeId::parse(identity)
                    .with_context(|| format!("--wal-replica {replica}"))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    match (specs.as_slice(), quorum) {
        ([single], None | Some(1)) => {
            eprintln!(
                "tatarus-extproc-server: the write-ahead log runs on one replica: a record lost \
                 with that disk is lost"
            );
            Ok(Replication::single(single.clone()))
        }
        _ => {
            let majority = specs
                .len()
                .checked_div(2)
                .and_then(|half| half.checked_add(1))
                .context("replica count")?;
            Ok(Replication::quorum(specs, quorum.unwrap_or(majority))
                .context("--wal-replica and --wal-quorum")?)
        }
    }
}

/// Parses `host:port`, where the host is a DNS name, an IPv4 address or an
/// IPv6 address in brackets.
pub(super) fn parse_address(text: &str) -> Result<Address> {
    let (host, port) = text
        .rsplit_once(':')
        .with_context(|| format!("{text} is not host:port"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port
        .parse()
        .with_context(|| format!("{text} has no valid port"))?;
    Ok(Address::new(host, port)?)
}

/// Apply the same durable grant-counter requirement as the armed Helm deployment.
pub(super) fn check_write_counter(
    adapters: Option<&Path>,
    authority: Option<SocketAddr>,
    directory: Option<&Path>,
    postgres: Option<&Path>,
) -> Result<()> {
    if adapters.is_some() && authority.is_some() {
        let counter = directory.xor(postgres);
        ensure!(
            counter.is_some_and(|path| !path.as_os_str().is_empty()),
            "--write-authority-listen with --security-adapters requires exactly one of \
             --grant-counter-dir or --grant-counter-postgres"
        );
    }
    Ok(())
}

#[cfg(test)]
mod write_counter_tests {
    use super::{Path, SocketAddr, check_write_counter};

    #[test]
    fn armed_write_authority_requires_one_durable_grant_counter() {
        let adapters = Some(Path::new("security.json"));
        let listen = Some(SocketAddr::from(([127, 0, 0, 1], 9444)));
        let dir = Some(Path::new("grants"));
        let pg = Some(Path::new("postgres.json"));
        let check = |local, remote| check_write_counter(adapters, listen, local, remote);

        assert!(check(None, None).is_err());
        assert!(check(dir, pg).is_err());
        assert!(check(Some(Path::new("")), None).is_err());
        assert!(check(dir, None).is_ok());
        assert!(check(None, pg).is_ok());
        assert!(check_write_counter(adapters, None, None, None).is_ok());
        assert!(check_write_counter(None, listen, None, None).is_ok());
    }
}

#[cfg(test)]
mod node_key_tests {
    use super::{NodeKeyArgs, Parser};

    #[derive(Parser)]
    struct Selection {
        #[command(flatten)]
        keys: NodeKeyArgs,
    }

    #[test]
    fn exactly_one_audit_key_source_is_required() {
        assert!(Selection::try_parse_from(["test"]).is_err());
        assert!(
            Selection::try_parse_from(["test", "--node-key", "a", "--node-pkcs11", "b"]).is_err()
        );
        for option in ["--node-key", "--node-pkcs11"] {
            assert!(Selection::try_parse_from(["test", option, "a"]).is_ok());
            assert!(Selection::try_parse_from(["test", option, "a", option, "b"]).is_err());
        }
    }
}
