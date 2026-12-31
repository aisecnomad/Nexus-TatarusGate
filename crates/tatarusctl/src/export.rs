//! Read-only listing of the records the Receipt WAL replicas hold and that verify.
//!
//! An independent reader states which operations, request digests and audiences the log
//! holds. The command reads every replica of the signed membership and verifies each copy
//! as `reconcile-wal` does, then writes what verified. It signs nothing. It holds no
//! checkpoint key and no root key, reads no witness and no receipt stream, and sends a
//! replica nothing but reads. The time of the read is the system clock's. No input may name
//! another.
//!
//! The access document and the grants of the writers apply as of the read, and a record
//! dated more than a minute after it does not verify. The certificate chain of a record is
//! checked at the time the record states, because a log outlives the keys that signed it.
//!
//! A listing says which records verified under these rules. It does not say that the key of
//! a writer was still in force at the read, or that nothing else was ever written: the
//! checkpoint and the witness of `reconcile-wal` check history. The file is not signed.
//! Whoever reads it trusts the account that wrote it.
//!
//! The listing carries the name of one deployment. The signed access document names that
//! deployment, and every replica must report that it applies the same document. A replica
//! of another deployment under the same identities is refused, and so is one that has not
//! reloaded.
//!
//! The listing also names the custody profile the reader chose, as the report of
//! `reconcile-wal` does. The strict profile is the default. A high-impact record names the
//! profile it was signed for and verifies under that one alone. Other records carry no
//! such mark. Roots that declare hardware custody refuse the test-environment profile of
//! ADR 0035. The profile does not say how the keys are held, so the listing names the
//! trust roots by digest and the custody they declare.
//!
//! A record is listed when one replica holds a copy that verifies. The entry names every
//! replica that does. Fewer than the write quorum is what an interrupted or refused write
//! leaves, and such a record does not show that anything was sent.
//!
//! # What a listing carries
//!
//! The members of each statement under their own names: identifiers, digests, numbers,
//! flags and times. Nothing listed is a credential. These members need care:
//!
//! - The `request_digest` of an intent or a mint and the `idempotency_key_digest` of an
//!   intent are plain SHA-256 digests, of the forwarded request and of the key. Whoever
//!   holds the listing can test a guess of a short value against them.
//! - The `grant` of a task grant is not listed. Its clauses carry argument values and its
//!   proof is the issuer's signed evidence. The listing gives the digest of the grant's
//!   subject in its place, which is the digest an intent cites as `task_grant_digest`.
//! - The `backend_reference` of an outcome is text a backend chose: up to 256 printable
//!   ASCII characters. A reader takes it as data.
//! - The `error` of a record that did not verify is the text of a record error, which
//!   quotes nothing from the record. The listing holds it to 256 printable ASCII
//!   characters all the same.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    Clock, KeyCustody, KeyId, OperationId, PodUid, Sha256Digest, SpiffeId, SystemClock, UnixMillis,
};
use tatarus_net::{Address, Client, IdentityPaths, IdentitySource};
use tatarus_trust::{TrustRoots, VersionGuard};
use tatarus_wal::reconcile::{Attested, VerifiedRecords};
use tatarus_wal::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, GrantRecord, MintRecord, RevocationAccepted,
};
use tatarus_wal::wire::HealthReport;
use tatarus_wal::{
    MtlsTransport, ReplicaSpec, ReplicaUnion, Replication, SignedAccess, StatementKind,
    UnionReader, UnverifiedRecord, WalProfile, Writer,
};
use tokio::time::Instant;

use crate::audit_capacity::CapacityPlan;
use crate::reconcile::{
    AuditOutput, ByteBudget, CONFIG_LIMIT, Identity, Peer, ScanBudget, json, private_directory,
    read,
};

/// The ordinary export keeps the original 16 MiB output ceiling.
#[cfg(test)]
const EXPORT_LIMIT: usize = 16 * 1024 * 1024;
const LARGE_EXPORT_LIMIT: usize = 384 * 1024 * 1024;
const SCHEMA: &str = "tatarusgate/wal-export/v1";
const RECORDS_FILE: &str = "records.json";
/// The state file of the access-document version guard, under the name `reconcile-wal`
/// keeps it in its witness directory.
const VERSIONS_FILE: &str = "access-versions.json";
/// The most characters of an error text that a listing carries.
const ERROR_TEXT_LIMIT: usize = 256;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Strict JSON configuration, owned by the reader's account.
    #[arg(long)]
    config: PathBuf,
    /// New private directory for records.json; never overwritten.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    identity: Identity,
    trust_roots: PathBuf,
    trust_roots_sha256: Sha256Digest,
    access: PathBuf,
    deployment: String,
    replicas: Vec<Peer>,
    /// Owner-only directory that keeps the highest access-document version accepted.
    state_dir: PathBuf,
    max_copies: u64,
    large_scan_max_bytes: Option<u64>,
    #[serde(default)]
    require_free_copies: u64,
    deadline_ms: u64,
    /// Explicit finite plan for larger complete scans.
    #[serde(default)]
    capacity_plan: Option<CapacityPlan>,
    /// Reads under the test-environment custody profile. Evaluation roots only.
    #[serde(default)]
    test_environment_evaluation_custody: bool,
}

/// The file the command writes.
#[derive(Serialize)]
struct Export<'a> {
    schema: &'static str,
    at: UnixMillis,
    deployment: &'a str,
    trust_roots_sha256: Sha256Digest,
    /// How the trust roots say their keys are held.
    custody: KeyCustody,
    /// The custody profile the records were verified under, as `reconcile-wal` names it.
    profile: &'static str,
    heads: &'a BTreeMap<SpiffeId, HealthReport>,
    verified: Vec<Verified<'a>>,
    unverified: Vec<Unverified<'a>>,
}

/// One record whose signature, certificate chain and writer grant passed.
#[derive(Serialize)]
struct Verified<'a> {
    kind: StatementKind,
    digest: Sha256Digest,
    /// Every replica whose copy verified.
    replicas: &'a BTreeSet<SpiffeId>,
    writer: ListedWriter<'a>,
    statement: Listed<'a>,
}

impl<'a> Verified<'a> {
    fn new<T>(
        union: &'a ReplicaUnion,
        record: &'a Attested<T>,
        statement: Listed<'a>,
    ) -> Result<Self> {
        let digest = record.digest();
        Ok(Self {
            kind: statement.kind(),
            digest,
            replicas: union
                .holders(&digest)
                .context("no replica holds a record of the union")?,
            writer: ListedWriter::of(record.writer()),
            statement,
        })
    }
}

/// The instance of the workload a record verified under: the pod its key is certified
/// for, or the key where the certificate names no pod.
#[derive(Serialize)]
struct ListedWriter<'a> {
    workload: &'a SpiffeId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pod_uid: Option<&'a PodUid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a KeyId>,
}

impl<'a> ListedWriter<'a> {
    fn of(writer: &'a Writer) -> Self {
        Self {
            workload: writer.workload(),
            pod_uid: writer.pod_uid(),
            key_id: writer.key_id(),
        }
    }
}

/// What a listing says of one statement: the statement itself, but for a task grant.
#[derive(Serialize)]
#[serde(untagged)]
enum Listed<'a> {
    Grant(ListedGrant<'a>),
    Intent(&'a DispatchIntent),
    Outcome(&'a DispatchOutcome),
    Mint(&'a MintRecord),
    ApprovalUse(&'a ApprovalUse),
    Revocation(&'a RevocationAccepted),
}

impl Listed<'_> {
    const fn kind(&self) -> StatementKind {
        match self {
            Self::Grant(_) => StatementKind::TaskGrant,
            Self::Intent(_) => StatementKind::DispatchIntent,
            Self::Outcome(_) => StatementKind::DispatchOutcome,
            Self::Mint(_) => StatementKind::MintRecord,
            Self::ApprovalUse(_) => StatementKind::ApprovalUse,
            Self::Revocation(_) => StatementKind::RevocationAccepted,
        }
    }
}

/// A task grant without its `grant` member, and with the digest that names the grant.
#[derive(Serialize)]
struct ListedGrant<'a> {
    operation_id: &'a OperationId,
    node: &'a SpiffeId,
    time: UnixMillis,
    grant_subject_digest: Sha256Digest,
}

/// One copy that did not verify, or that verified under a workload with no grant for it.
/// Nothing here is trusted. The claimed operation only says where to look.
#[derive(Serialize)]
struct Unverified<'a> {
    digest: Sha256Digest,
    kind: StatementKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    claimed_operation_id: Option<&'a OperationId>,
    error: String,
}

impl<'a> Unverified<'a> {
    fn new(record: &'a UnverifiedRecord) -> Self {
        Self {
            digest: record.digest(),
            kind: record.kind(),
            claimed_operation_id: record.claimed_operation_id(),
            error: error_text(record.error()),
        }
    }
}

/// The text of a record error as a listing carries it. A record error holds no text from
/// the record. The bound keeps a listing to short printable ASCII if one ever does.
fn error_text(error: &impl Display) -> String {
    error
        .to_string()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(ERROR_TEXT_LIMIT)
        .collect()
}

// Each function below names every member of its statement. A member added to a statement
// stops the build here until someone has decided whether a listing may carry it.

fn grant(statement: &GrantRecord) -> Result<Listed<'_>> {
    let GrantRecord {
        operation_id,
        node,
        time,
        grant: _,
    } = statement;
    Ok(Listed::Grant(ListedGrant {
        operation_id,
        node,
        time: *time,
        grant_subject_digest: statement
            .subject_digest()
            .context("a task grant's subject has no canonical form")?,
    }))
}

fn intent(statement: &DispatchIntent) -> Listed<'_> {
    let DispatchIntent {
        operation_id: _,
        node: _,
        time: _,
        txn: _,
        sub: _,
        actor: _,
        backend: _,
        tool: _,
        target: _,
        request_digest: _,
        idempotency_key_digest: _,
        tool_pin: _,
        registry_version: _,
        policy_bundle_versions: _,
        revocation_seq: _,
        call_deadline: _,
        high_impact: _,
        task_grant_digest: _,
        approval_h: _,
    } = statement;
    Listed::Intent(statement)
}

fn outcome(statement: &DispatchOutcome) -> Listed<'_> {
    let DispatchOutcome {
        operation_id: _,
        node: _,
        time: _,
        outcome: _,
        backend_reference: _,
        response_withheld: _,
        resolved_by: _,
    } = statement;
    Listed::Outcome(statement)
}

fn mint(statement: &MintRecord) -> Listed<'_> {
    let MintRecord {
        operation_id: _,
        jti: _,
        txn: _,
        node: _,
        time: _,
        kind: _,
        sub: _,
        actor: _,
        audience: _,
        scope: _,
        hops_left: _,
        approval_h: _,
        request_digest: _,
    } = statement;
    Listed::Mint(statement)
}

fn approval_use(statement: &ApprovalUse) -> Listed<'_> {
    let ApprovalUse {
        ticket_id: _,
        h: _,
        txn: _,
        approvers: _,
        time: _,
        operation_id: _,
    } = statement;
    Listed::ApprovalUse(statement)
}

fn revocation(statement: &RevocationAccepted) -> Listed<'_> {
    let RevocationAccepted {
        entry_digest: _,
        sequence: _,
        target: _,
        time: _,
        stored_in_database: _,
    } = statement;
    Listed::Revocation(statement)
}

/// The place of a kind in [`StatementKind::ALL`], which is the order of a listing.
fn rank(kind: StatementKind) -> usize {
    StatementKind::ALL
        .iter()
        .position(|each| *each == kind)
        .unwrap_or(usize::MAX)
}

/// The canonical JSON of the listing: verified records by kind and then by digest.
fn encode(
    at: UnixMillis,
    deployment: &str,
    (trust_roots_sha256, custody): (Sha256Digest, KeyCustody),
    profile: WalProfile,
    union: &ReplicaUnion,
    limit: usize,
) -> Result<Vec<u8>> {
    let VerifiedRecords {
        task_grants,
        intents,
        outcomes,
        mints,
        approval_uses,
        revocations,
    } = union.records();
    let mut verified = Vec::new();
    for record in task_grants {
        verified.push(Verified::new(union, record, grant(record.statement())?)?);
    }
    for record in intents {
        verified.push(Verified::new(union, record, intent(record.statement()))?);
    }
    for record in outcomes {
        verified.push(Verified::new(union, record, outcome(record.statement()))?);
    }
    for record in mints {
        verified.push(Verified::new(union, record, mint(record.statement()))?);
    }
    for record in approval_uses {
        let statement = approval_use(record.statement());
        verified.push(Verified::new(union, record, statement)?);
    }
    for record in revocations {
        verified.push(Verified::new(
            union,
            record,
            revocation(record.statement()),
        )?);
    }
    verified.sort_by_key(|entry| (rank(entry.kind), entry.digest));
    // One digest can be listed twice here, for two reasons, so the reason orders too.
    let mut unverified: Vec<_> = union.unverified().iter().map(Unverified::new).collect();
    unverified.sort_by(|a, b| {
        (rank(a.kind), a.digest, &a.error).cmp(&(rank(b.kind), b.digest, &b.error))
    });
    let listing = Export {
        schema: SCHEMA,
        at,
        deployment,
        trust_roots_sha256,
        custody,
        profile: if profile.is_test_environment() {
            "test-environment"
        } else {
            "production"
        },
        heads: union.heads(),
        verified,
        unverified,
    };
    serde_json::to_writer(ByteBudget(limit), &listing)
        .context("the export exceeds its byte limit")?;
    let encoded = canonical_bytes_of(&listing)?;
    ensure!(encoded.len() <= limit, "the export exceeds its byte limit");
    Ok(encoded)
}

pub(crate) async fn run(args: Args) -> Result<()> {
    run_within(args, LARGE_EXPORT_LIMIT).await
}

/// Runs the export and refuses a listing of more than `limit` bytes.
async fn run_within(args: Args, limit: usize) -> Result<()> {
    // Each refusal names the input it is about, and nothing that input holds.
    let config: Config =
        json(&args.config, CONFIG_LIMIT).context("cannot use the configuration")?;
    ensure!(
        !(config.capacity_plan.is_some() && config.large_scan_max_bytes.is_some()),
        "specify either capacity_plan or large_scan_max_bytes, not both"
    );
    let (scan_copies, wal_byte_limit, capacity_plan, budget_export_limit) =
        if config.capacity_plan.is_some() {
            let capacity =
                CapacityPlan::resolve(config.capacity_plan, config.max_copies, config.deadline_ms)
                    .context("invalid scan budget or deadline")?;
            let scan_copies = config
                .max_copies
                .checked_sub(config.require_free_copies)
                .with_context(|| {
                    format!(
                        "required free WAL copies ({}) exceed max_copies ({})",
                        config.require_free_copies, config.max_copies
                    )
                })?;
            (scan_copies, None, Some(capacity), usize::MAX)
        } else {
            let budget = ScanBudget::new(
                config.max_copies,
                config.require_free_copies,
                config.deadline_ms,
                config.large_scan_max_bytes,
            )?;
            (
                budget.scan_copies,
                Some(budget.wal_bytes),
                None,
                budget.export_limit,
            )
        };
    // Without a slash at the end, which would make the check below follow a link.
    let output: PathBuf = args.output.components().collect();
    ensure!(output.is_absolute(), "output must be an absolute path");
    // Checked again when the directory is created. Here it saves a read of the replicas.
    match fs::symlink_metadata(&output) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Ok(_) => bail!("output already exists; an export takes a new directory"),
        Err(error) => return Err(error).context("cannot inspect the output path"),
    }
    let output_parent = output
        .parent()
        .context("output needs a parent")?
        .canonicalize()
        .context("cannot find the parent of the output")?;
    let state_path = config
        .state_dir
        .canonicalize()
        .context("cannot find the state directory")?;
    ensure!(
        !output_parent.starts_with(&state_path),
        "the export must be outside the state directory"
    );
    let run_output = AuditOutput::new(&output, &output_parent)?;
    let limit = limit.min(budget_export_limit);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now();
    // Either custody is accepted: the command verifies under these roots and signs nothing.
    let roots = TrustRoots::load(
        &read(&config.trust_roots, 1024 * 1024).context("cannot read the trust roots")?,
        &config.trust_roots_sha256,
    )
    .context("cannot use the trust roots")?;
    // The reader chooses its custody profile itself, as each writer and replica does. The
    // test-environment one is refused under roots that declare hardware custody.
    let profile = WalProfile::for_deployment(&roots, config.test_environment_evaluation_custody)
        .context("cannot use the test-environment custody profile under these trust roots")?;
    let access = SignedAccess::load(
        &read(&config.access, 512 * 1024).context("cannot read the access document")?,
        &roots,
        now,
    )
    .context("cannot use the access document")?;
    let membership: BTreeSet<_> = config.replicas.iter().map(|r| r.identity.clone()).collect();
    ensure!(
        membership == *access.replicas() && membership.len() == config.replicas.len(),
        "configured replicas must equal the complete signed membership"
    );
    let replicas: Vec<_> = config
        .replicas
        .iter()
        .map(|r| {
            Ok(ReplicaSpec {
                address: Address::new(&r.host, r.port)
                    .context("cannot use the address of a replica")?,
                identity: r.identity.clone(),
            })
        })
        .collect::<Result<_>>()?;
    let replication = match replicas.as_slice() {
        [only] => Replication::single(only.clone()),
        _ => Replication::quorum(
            replicas.clone(),
            replicas.len().saturating_div(2).saturating_add(1),
        )
        .context("cannot use the configured replicas")?,
    };
    private_directory(&config.state_dir).context("cannot use the state directory")?;
    let versions = VersionGuard::open(&config.state_dir.join(VERSIONS_FILE))
        .context("cannot use the state directory")?;
    let first = replicas.first().context("no replicas")?;
    // The version and the digest name the document. A replica reports the ones it applies.
    let applied = (access.version(), *access.digest());
    let grants = access
        .accept_for(&config.deployment, &first.identity, &versions)
        .context("cannot accept the access document")?;
    let identity = IdentitySource::from_files_pinned(
        IdentityPaths {
            certificate_chain: config.identity.certificate_chain,
            private_key: config.identity.private_key,
            trust_bundle: config.identity.trust_bundle,
        },
        clock,
    )
    .context("cannot use the reader's identity")?;
    ensure!(
        identity.current().spiffe_id() == &config.identity.spiffe_id
            && grants.may_read(&config.identity.spiffe_id)
            && !grants.is_writer(&config.identity.spiffe_id)
            && !membership.contains(&config.identity.spiffe_id),
        "export identity is not the enrolled reader"
    );
    let transport = MtlsTransport::new(Client::new(identity));
    let mut reader = UnionReader::new(replication, &roots, &grants, scan_copies)
        .with_profile(profile)
        .require_access_document(applied.0, applied.1);
    if let Some(wal_bytes) = wal_byte_limit {
        reader = reader.with_byte_limit(wal_bytes);
    }
    if let Some(capacity) = capacity_plan {
        reader = reader.with_retained_byte_budget(capacity.memory_bytes);
    }
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(config.deadline_ms))
        .context("deadline overflow")?;
    let union = reader.read(&transport, now, deadline).await?;
    let healthy = union
        .heads()
        .values()
        .all(|head| head.dropped_bytes_at_open == 0 && head.conflicts_refused == 0);
    let anchor = (config.trust_roots_sha256, roots.custody());
    let limit = if let Some(capacity) = capacity_plan {
        limit.min(capacity.output_limit(union.retained_bytes())?)
    } else {
        limit
    };
    let encoded = encode(now, &config.deployment, anchor, profile, &union, limit)?;
    ensure!(encoded.len() <= limit, "the export exceeds its byte limit");
    // The listing is durable before the command says anything about it. A directory left
    // by an interrupted write is never reused.
    run_output
        .write_new(&[(RECORDS_FILE, &encoded)])
        .context("cannot write records.json")?;
    ensure!(
        healthy && union.unverified().is_empty(),
        "records did not verify or a replica reports damage; inspect records.json \
         (nothing on a replica was retried or changed)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::path::Path;
    use std::sync::RwLock;

    use clap::Parser;
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    use rustix::io::Errno;
    use serde_json::json;
    use tatarus_canon::ParseAsError;
    use tatarus_core::{
        ActionClass, BackendName, GrantBound, GrantClause, GrantIssuer, GrantProof, GrantSelector,
        Jti, KeyCustody, Namespace, Outcome, PersonId, ResourceUri, ScopeName, SignedTaskGrant,
        Subject, TaskGrant, TicketId, ToolName, TrustDomain, Txn, UserHandle,
    };
    use tatarus_crypto::dsse::Envelope;
    use tatarus_crypto::random::random_array;
    use tatarus_crypto::{
        DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
        SignatureAlgorithm, SigningKey, sha256,
    };
    use tatarus_devpki::DevCa;
    use tatarus_net::{
        IdentityError, ServerLimits, ServerTlsPolicy, ShutdownReport, WorkloadIdentity,
    };
    use tatarus_trust::{
        CertificateRequest, NodeCertificateRequest, Role, RollbackError, TrustRoot,
        TrustRootsDocument, TrustSigner, WorkingKeyClass, issue_key_certificate,
        issue_node_certificate,
    };
    use tatarus_wal::statement::{
        Approver, Approvers, BackendReference, BundleVersions, MintKind, RevocationTarget, Scopes,
    };
    use tatarus_wal::{
        AccessDocumentError, NodeSigner, PublishedAccess, ReplicaConfig, Statement, Transport,
        TransportError, WalAccess, WalProfile, WalRecord, WalStore, sign_access_document,
    };
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    use super::*;

    const DEPLOYMENT: &str = "export-deployment";
    const HOUR: Duration = Duration::from_secs(60 * 60);
    const ALL: [usize; 3] = [0, 1, 2];

    fn private_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn soon() -> Instant {
        Instant::now().checked_add(Duration::from_secs(10)).unwrap()
    }

    fn workload(path: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://export.test/ns/{path}")).unwrap()
    }

    fn reader() -> SpiffeId {
        workload("audit/sa/reader")
    }

    fn engine() -> SpiffeId {
        workload("gateway/sa/engine")
    }

    fn token_service() -> SpiffeId {
        workload("tatarus-system/sa/token-service")
    }

    fn revocation_service() -> SpiffeId {
        workload("tatarus-system/sa/revocation")
    }

    /// The grants the deployment signs: each service writes its own kinds and one workload
    /// reads.
    fn grants() -> WalAccess {
        WalAccess::new()
            .allow_writer(
                engine(),
                [
                    StatementKind::TaskGrant,
                    StatementKind::DispatchIntent,
                    StatementKind::DispatchOutcome,
                ],
            )
            .allow_writer(
                token_service(),
                [StatementKind::MintRecord, StatementKind::ApprovalUse],
            )
            .allow_writer(revocation_service(), [StatementKind::RevocationAccepted])
            .allow_reader(reader())
    }

    // ---- Statements ----------------------------------------------------------

    fn operation(n: u8) -> OperationId {
        OperationId::parse(&format!("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a{n:04x}")).unwrap()
    }

    fn txn() -> Txn {
        Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap()
    }

    fn digest(n: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([n; 32])
    }

    fn subject() -> Subject {
        Subject::User(UserHandle::from_bytes([7; 8]))
    }

    /// The intent of operation `n`, whose request has the digest of `n`.
    fn intent_at(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchIntent {
        let platform = Namespace::parse("platform").unwrap();
        DispatchIntent {
            operation_id: operation(n),
            node: node.clone(),
            time,
            txn: txn(),
            sub: subject(),
            actor: workload("agents/sa/assistant"),
            backend: BackendName::parse("payments").unwrap(),
            tool: ToolName::parse("pay.create").unwrap(),
            target: ResourceUri::parse("https://payments.example/v1/pay").unwrap(),
            request_digest: digest(n),
            idempotency_key_digest: Some(digest(n.wrapping_add(100))),
            tool_pin: digest(50),
            registry_version: 3,
            policy_bundle_versions: BundleVersions::new(std::iter::once((platform, 4)).collect())
                .unwrap(),
            revocation_seq: 12,
            call_deadline: time.plus(Duration::from_secs(60)),
            high_impact: false,
            task_grant_digest: None,
            approval_h: None,
        }
    }

    fn outcome_at(node: &SpiffeId, n: u8, time: UnixMillis) -> DispatchOutcome {
        DispatchOutcome {
            operation_id: operation(n),
            node: node.clone(),
            time,
            outcome: Outcome::Committed,
            backend_reference: Some(BackendReference::parse("pay_0001").unwrap()),
            response_withheld: false,
            resolved_by: None,
        }
    }

    /// The mint of token `token`, for operation `n` where one is named.
    fn mint_at(token: u8, n: Option<u8>, time: UnixMillis) -> MintRecord {
        MintRecord {
            operation_id: n.map(operation),
            jti: Jti::parse(&format!("5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b{token:04x}")).unwrap(),
            txn: txn(),
            node: token_service(),
            time,
            kind: MintKind::Exchange,
            sub: subject(),
            actor: workload("agents/sa/assistant"),
            audience: ResourceUri::parse("https://payments.example/v1").unwrap(),
            scope: Scopes::new(
                std::iter::once(ScopeName::parse("payments:write").unwrap()).collect(),
            )
            .unwrap(),
            hops_left: 1,
            approval_h: None,
            request_digest: n.map(digest),
        }
    }

    fn approval_use_at(n: u8, time: UnixMillis, key_id: KeyId) -> ApprovalUse {
        ApprovalUse {
            ticket_id: TicketId::parse("apr-7d4f9c40-83a0-4f31-8e4d-9a5b3c7d0001").unwrap(),
            h: digest(n.wrapping_add(200)),
            txn: txn(),
            approvers: Approvers::new(vec![Approver {
                person: PersonId::parse("person:alice").unwrap(),
                key_id,
            }])
            .unwrap(),
            time,
            operation_id: operation(n),
        }
    }

    fn revocation_at(time: UnixMillis) -> RevocationAccepted {
        RevocationAccepted {
            entry_digest: digest(77),
            sequence: 41,
            target: RevocationTarget::Txn(txn()),
            time,
            stored_in_database: false,
        }
    }

    /// A signed grant whose clause bounds an argument value and whose proof is an owner's
    /// assertion. A replica stores it as it is given: it does not check the issuer.
    fn grant_at(time: UnixMillis) -> SignedTaskGrant {
        SignedTaskGrant {
            subject: TaskGrant {
                txn: txn(),
                sub: subject(),
                actor: workload("agents/sa/assistant"),
                registry_digest: digest(7),
                issuer: GrantIssuer::Owner(PersonId::parse("person:alice").unwrap()),
                issued_at: time,
                expires_at: time.plus(Duration::from_secs(300)),
                nonce: TicketId::from_random(random_array().unwrap()),
                clauses: vec![GrantClause {
                    selector: GrantSelector::Class(ActionClass::InternalRecord),
                    argument: "recipient".to_owned(),
                    bound: GrantBound::Equals("\"acct-1\"".to_owned()),
                }],
            },
            proof: GrantProof::Owner {
                challenge_id: random_array().unwrap(),
                credential_id: "cred-1".to_owned(),
                authenticator_data: vec![0x44; 37],
                client_data_json: br#"{"type":"webauthn.get"}"#.to_vec(),
                signature: vec![0x55; 64],
            },
        }
    }

    // ---- The deployment ------------------------------------------------------

    /// The enrolment root of a test deployment, held in memory. It reports the custody it
    /// is told to: only a test can say hardware of such a key.
    struct EnrolmentRoot {
        key: SigningKey,
        caller: SpiffeId,
        custody: KeyCustody,
    }

    impl KeyManager for EnrolmentRoot {
        fn custody(&self) -> KeyCustody {
            self.custody
        }

        fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
            if class != RootKeyClass::Enrolment {
                return Err(KeyManagerError::AccessDenied);
            }
            Ok(self.key.public_key())
        }

        fn sign_with_root(
            &self,
            class: RootKeyClass,
            caller: &SpiffeId,
            message: &[u8],
        ) -> Result<Vec<u8>, KeyManagerError> {
            if class != RootKeyClass::Enrolment || caller != &self.caller {
                return Err(KeyManagerError::AccessDenied);
            }
            self.key.sign(message).map_err(|_| KeyManagerError::Failed)
        }

        fn derive(
            &self,
            _: DerivationMaster,
            _: &SpiffeId,
            _: &[&[u8]],
        ) -> Result<Secret<32>, KeyManagerError> {
            Err(KeyManagerError::AccessDenied)
        }
    }

    /// The authority for node audit keys: pinned roots and an enrolment signing key.
    struct Authority {
        custody: KeyCustody,
        now: UnixMillis,
        root_bytes: Vec<u8>,
        roots: Arc<TrustRoots>,
        checkpoint_key: SigningKey,
        enrolment_key: SigningKey,
        enrolment_cert: Envelope,
    }

    impl Authority {
        /// Roots that declare `custody` and name `administrator` as a platform
        /// administrator.
        fn new(custody: KeyCustody, administrator: &PublicKey) -> Self {
            let now = SystemClock.now();
            let day = Duration::from_secs(24 * 60 * 60);
            let root = EnrolmentRoot {
                key: SigningKey::generate(SignatureAlgorithm::Es256).unwrap(),
                caller: workload("tatarus-system/sa/enrolment"),
                custody,
            };
            let checkpoint_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
            let document = TrustRootsDocument::new(
                TrustDomain::parse("export.test").unwrap(),
                1,
                custody,
                vec![
                    TrustRoot {
                        class: RootKeyClass::Enrolment,
                        key: root.key.public_key(),
                        not_before: now.minus(day),
                        not_after: now.plus(day),
                    },
                    TrustRoot {
                        class: RootKeyClass::LedgerCheckpoint,
                        key: checkpoint_key.public_key(),
                        not_before: now.minus(day),
                        not_after: now.plus(day),
                    },
                ],
                vec![TrustSigner {
                    subject: PersonId::parse("person:auditor1").unwrap(),
                    key: administrator.clone(),
                    roles: BTreeSet::from([Role::PlatformAdmin]),
                    not_after: now.plus(day),
                }],
            );
            let root_bytes = document.to_canonical_bytes().unwrap();
            let roots = Arc::new(TrustRoots::load(&root_bytes, &sha256(&root_bytes)).unwrap());
            let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
            let enrolment_cert = issue_key_certificate(
                &root,
                RootKeyClass::Enrolment,
                &root.caller,
                CertificateRequest {
                    class: WorkingKeyClass::EnrolmentSigning,
                    key: enrolment_key.public_key(),
                    subject: root.caller.clone(),
                    pod_uid: None,
                    issued_at: now.minus(HOUR.saturating_mul(2)),
                    not_before: now.minus(HOUR.saturating_mul(2)),
                    not_after: now.plus(HOUR.saturating_mul(10)),
                },
            )
            .unwrap();
            Self {
                custody,
                now,
                root_bytes,
                roots,
                checkpoint_key,
                enrolment_key,
                enrolment_cert,
            }
        }
    }

    /// An enrolled writer: its node audit key with the chain that certifies it, and its
    /// connection to the replicas.
    struct Node {
        signer: NodeSigner,
        key_id: KeyId,
        transport: MtlsTransport,
    }

    /// A deployment on loopback: three replicas, the files of a reader and its
    /// configuration.
    struct Rig {
        dir: tempfile::TempDir,
        administrator: SigningKey,
        authority: Authority,
        ca: DevCa,
        /// The custody profile of every replica and every writer of the deployment.
        profile: WalProfile,
        replicas: Vec<ReplicaSpec>,
        stores: Vec<WalStore>,
        /// What each replica applies. A reload replaces it.
        published: Vec<Arc<RwLock<PublishedAccess>>>,
        servers: Vec<(oneshot::Sender<()>, JoinHandle<ShutdownReport>)>,
        config: serde_json::Value,
    }

    impl Rig {
        /// Starts replicas that apply `served`. The signed access document always holds
        /// [`grants`], so a difference is a replica that admits what the deployment did not
        /// sign.
        async fn start(custody: KeyCustody, served: &WalAccess) -> Self {
            Self::start_for(custody, served, false).await
        }

        /// As [`Rig::start`]. With `test_environment`, the replicas and the writers use the
        /// test-environment custody profile, which roots under evaluation custody allow.
        async fn start_for(
            custody: KeyCustody,
            served: &WalAccess,
            test_environment: bool,
        ) -> Self {
            Self::start_in(private_tempdir(), custody, served, test_environment).await
        }

        /// As [`Rig::start_for`], in `dir`. Replica `n` opens the log it finds there under
        /// `wal-n`.
        async fn start_in(
            dir: tempfile::TempDir,
            custody: KeyCustody,
            served: &WalAccess,
            test_environment: bool,
        ) -> Self {
            let administrator = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
            let authority = Authority::new(custody, &administrator.public_key());
            let profile = WalProfile::for_deployment(&authority.roots, test_environment).unwrap();
            let domain = TrustDomain::parse("export.test").unwrap();
            let ca = DevCa::generate(&domain).unwrap();
            let members: BTreeSet<_> = (0..3)
                .map(|n| workload(&format!("wal/sa/replica-{n}")))
                .collect();
            let document =
                sign_access_document(1, DEPLOYMENT, &members, &grants(), &[&administrator])
                    .unwrap();
            let access = SignedAccess::load(&document, &authority.roots, authority.now).unwrap();
            let mut replicas = Vec::new();
            let mut stores = Vec::new();
            let mut published = Vec::new();
            let mut servers = Vec::new();
            for (n, member) in members.iter().enumerate() {
                let issued = ca
                    .issue_workload(member, None, HOUR, authority.now)
                    .unwrap();
                let identity = WorkloadIdentity::from_pem(
                    issued.cert_chain_pem().as_bytes(),
                    issued.private_key_pem().as_bytes(),
                    ca.bundle_pem().as_bytes(),
                )
                .unwrap();
                let tls = tatarus_net::server_config(
                    IdentitySource::fixed(identity, Arc::new(SystemClock)),
                    ServerTlsPolicy {
                        allowed_trust_domains: BTreeSet::from([domain.clone()]),
                        require_pod_uid: false,
                    },
                )
                .unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                replicas.push(ReplicaSpec {
                    address: Address::from(listener.local_addr().unwrap()),
                    identity: member.clone(),
                });
                let (store, opened) = WalStore::open_for(
                    &dir.path().join(format!("wal-{n}")),
                    tatarus_wal::store::default_log_options(),
                    profile,
                )
                .unwrap();
                stores.push(store.clone());
                let publication = Arc::new(RwLock::new(PublishedAccess {
                    grants: served.clone(),
                    version: access.version(),
                    digest: *access.digest(),
                    not_before: access.not_before(),
                    not_after: access.not_after(),
                }));
                published.push(publication.clone());
                let config = ReplicaConfig {
                    identity: member.clone(),
                    access: served.clone(),
                    access_version: access.version(),
                    access_digest: *access.digest(),
                    access_not_before: access.not_before(),
                    access_not_after: access.not_after(),
                    publication: Some(publication),
                    roots: authority.roots.clone(),
                    clock: Arc::new(SystemClock),
                    limits: ServerLimits {
                        shutdown_grace: Duration::from_millis(100),
                        ..ReplicaConfig::default_limits()
                    },
                };
                let (stop, stopped) = oneshot::channel::<()>();
                let task = tokio::spawn(tatarus_wal::serve(
                    listener,
                    tls,
                    store,
                    opened,
                    config,
                    async move {
                        stopped.await.ok();
                    },
                ));
                servers.push((stop, task));
            }
            let mut rig = Self {
                dir,
                administrator,
                authority,
                ca,
                profile,
                replicas,
                stores,
                published,
                servers,
                config: serde_json::Value::Null,
            };
            let state_dir = rig.path("state");
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&state_dir)
                .unwrap();
            let peers: Vec<_> = rig
                .replicas
                .iter()
                .map(|replica| {
                    json!({
                        "host": replica.address.host(),
                        "port": replica.address.port(),
                        "identity": replica.identity,
                    })
                })
                .collect();
            rig.config = json!({
                "identity": rig.identity_files("reader", &reader()),
                "trust_roots": rig.file("roots.json", &rig.authority.root_bytes),
                "trust_roots_sha256": sha256(&rig.authority.root_bytes),
                "access": rig.file("access.json", &document),
                "deployment": DEPLOYMENT,
                "replicas": peers,
                "state_dir": state_dir,
                "max_copies": 100,
                "deadline_ms": 5000,
            });
            rig
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Writes a new private file and returns its path.
        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.path(name);
            crate::write_new(&path, bytes).unwrap();
            path
        }

        /// The identity member of a configuration: the files of a certificate for
        /// `workload`, and its name.
        fn identity_files(&self, name: &str, workload: &SpiffeId) -> serde_json::Value {
            let issued = self
                .ca
                .issue_workload(workload, None, HOUR, self.authority.now)
                .unwrap();
            json!({
                "certificate_chain":
                    self.file(&format!("{name}.pem"), issued.cert_chain_pem().as_bytes()),
                "private_key":
                    self.file(&format!("{name}.key"), issued.private_key_pem().as_bytes()),
                "trust_bundle":
                    self.file(&format!("{name}.ca.pem"), self.ca.bundle_pem().as_bytes()),
                "spiffe_id": workload,
            })
        }

        fn members(&self) -> BTreeSet<SpiffeId> {
            self.replicas.iter().map(|r| r.identity.clone()).collect()
        }

        /// An access document for this membership with [`grants`], in a new file.
        fn access_file(&self, name: &str, version: u64, deployment: &str) -> PathBuf {
            self.access_file_with(name, version, deployment, &grants())
        }

        /// An access document for this membership with `access`, in a new file.
        fn access_file_with(
            &self,
            name: &str,
            version: u64,
            deployment: &str,
            access: &WalAccess,
        ) -> PathBuf {
            let document = sign_access_document(
                version,
                deployment,
                &self.members(),
                access,
                &[&self.administrator],
            )
            .unwrap();
            self.file(name, &document)
        }

        /// Makes the replicas `on` apply the access document in `file`, as a reload does.
        fn reload(&self, on: &[usize], file: &Path) {
            let document = fs::read(file).unwrap();
            let access =
                SignedAccess::load(&document, &self.authority.roots, SystemClock.now()).unwrap();
            for n in on {
                *self.published[*n].write().unwrap() = PublishedAccess {
                    grants: grants(),
                    version: access.version(),
                    digest: *access.digest(),
                    not_before: access.not_before(),
                    not_after: access.not_after(),
                };
            }
        }

        /// An enrolled node of `workload`, as the pod `pod` where one is named.
        fn node(&self, workload: &SpiffeId, pod: Option<&PodUid>) -> Node {
            let now = self.authority.now;
            let key = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
            let key_id = key.public_key().key_id();
            let chain = issue_node_certificate(
                &self.authority.enrolment_key,
                &self.authority.enrolment_cert,
                NodeCertificateRequest {
                    key: key.public_key(),
                    subject: workload.clone(),
                    pod_uid: pod.cloned(),
                    issued_at: now.minus(HOUR),
                    not_before: now.minus(HOUR),
                    not_after: now.plus(HOUR),
                },
            )
            .unwrap();
            let signer = NodeSigner::new(
                key,
                self.authority.custody,
                chain,
                &self.authority.roots,
                now,
            )
            .unwrap()
            .with_profile(self.profile);
            let issued = self.ca.issue_workload(workload, pod, HOUR, now).unwrap();
            let identity = WorkloadIdentity::from_pem(
                issued.cert_chain_pem().as_bytes(),
                issued.private_key_pem().as_bytes(),
                self.ca.bundle_pem().as_bytes(),
            )
            .unwrap();
            Node {
                signer,
                key_id,
                transport: MtlsTransport::new(Client::new(IdentitySource::fixed(
                    identity,
                    Arc::new(SystemClock),
                ))),
            }
        }

        /// Signs `statement` as `node` and stores the record on the replicas `on`.
        async fn write(&self, node: &Node, statement: Statement, on: &[usize]) -> WalRecord {
            let record = node.signer.sign(&statement, &SystemClock).unwrap();
            for replica in on.iter().map(|n| &self.replicas[*n]) {
                let ack = node
                    .transport
                    .append(replica, &record, soon())
                    .await
                    .unwrap();
                assert_eq!(ack.digest, record.digest());
            }
            record
        }

        /// Runs the export under `config` into the new directory `name`.
        async fn export(&self, config: &serde_json::Value, name: &str) -> Result<()> {
            let file = self.file(
                &format!("{}.config.json", name.replace('/', "-")),
                &canonical_bytes_of(config).unwrap(),
            );
            run(Args {
                config: file,
                output: self.path(name),
            })
            .await
        }

        /// Runs an export that must fail before anything is written, and returns why.
        async fn refused(&self, config: &serde_json::Value, name: &str) -> anyhow::Error {
            let error = self.export(config, name).await.unwrap_err();
            assert!(
                fs::symlink_metadata(self.path(name)).is_err(),
                "a refused export wrote {name}"
            );
            error
        }

        /// The listing in the directory `name`, which must hold nothing else.
        fn listing(&self, name: &str) -> serde_json::Value {
            let directory = self.path(name);
            let file = directory.join(RECORDS_FILE);
            assert_eq!(mode(&directory), 0o700);
            assert_eq!(mode(&file), 0o600);
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
            let bytes = fs::read(&file).unwrap();
            let listing: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            // The file is the one canonical spelling of what it says, and the strict parser
            // reads it.
            assert_eq!(canonical_bytes_of(&listing).unwrap(), bytes);
            assert!(json::<serde_json::Value>(&file, EXPORT_LIMIT).is_ok());
            listing
        }

        async fn stop(self) {
            for (stop, task) in self.servers {
                stop.send(()).unwrap();
                task.await.unwrap();
            }
        }
    }

    /// The names of the replicas that `on` numbers, in the order of a listing.
    fn replicas(on: &[usize]) -> serde_json::Value {
        on.iter()
            .map(|n| workload(&format!("wal/sa/replica-{n}")))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|name| json!(name))
            .collect()
    }

    fn listed(
        kind: &str,
        record: &WalRecord,
        on: &[usize],
        writer: &serde_json::Value,
        statement: serde_json::Value,
    ) -> serde_json::Value {
        json!({
            "kind": kind,
            "digest": record.digest(),
            "replicas": replicas(on),
            "writer": writer,
            "statement": statement,
        })
    }

    // ---- Tests ---------------------------------------------------------------

    #[test]
    fn command_takes_a_configuration_and_an_output_and_no_time_or_checkpoint() {
        let base = [
            "tatarusctl",
            "export-wal",
            "--config",
            "/config",
            "--output",
            "/output",
        ];
        assert!(crate::Args::try_parse_from(base).is_ok());
        assert!(crate::Args::try_parse_from(&base[..4]).is_err());
        for extra in [
            &["--initialize"][..],
            &["--as-of", "1"],
            &["--previous-checkpoint", "/previous"],
            &["--expected-checkpoint", "pin"],
        ] {
            assert!(
                crate::Args::try_parse_from(base.into_iter().chain(extra.iter().copied())).is_err()
            );
        }
    }

    #[test]
    fn an_error_text_in_a_listing_is_short_printable_ascii() {
        // The texts of today pass as they are.
        let fixed = "the signing workload may not write this kind of statement";
        assert_eq!(error_text(&fixed), fixed);
        // Control characters, line breaks and characters that reorder text do not.
        assert_eq!(error_text(&"a\u{1b}[31mb\r\nc\u{202e}d\u{0}"), "a[31mbcd");
        assert_eq!(error_text(&"x".repeat(1000)), "x".repeat(ERROR_TEXT_LIMIT));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn export_lists_every_verified_record_once_by_kind_and_then_by_digest() {
        let mut rig = Rig::start(KeyCustody::Hardware, &grants()).await;
        // `reconcile-wal` refuses roots that declare hardware custody, because it signs with
        // a key file. This command signs nothing and reads under them.
        assert_eq!(rig.authority.roots.custody(), KeyCustody::Hardware);
        let pod = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01").unwrap();
        let engine_node = rig.node(&engine(), Some(&pod));
        let token_node = rig.node(&token_service(), None);
        let revocation_node = rig.node(&revocation_service(), None);
        let time = SystemClock.now();

        let signed_grant = grant_at(time);
        let grant_digest = sha256(&canonical_bytes_of(&signed_grant.subject).unwrap());
        let grant = GrantRecord {
            operation_id: operation(1),
            node: engine(),
            time,
            grant: signed_grant,
        };
        let intent = DispatchIntent {
            task_grant_digest: Some(grant_digest),
            ..intent_at(&engine(), 1, time)
        };
        let outcome = outcome_at(&engine(), 1, time);
        let mints = [mint_at(1, Some(1), time), mint_at(2, None, time)];
        let approval = approval_use_at(1, time, token_node.key_id.clone());
        let revocation = revocation_at(time);

        let grant_record = rig
            .write(&engine_node, Statement::TaskGrant(Box::new(grant)), &ALL)
            .await;
        let intent_record = rig
            .write(&engine_node, Statement::Intent(intent.clone()), &ALL)
            .await;
        // One write reached a quorum and no more, and the only copy of another is outside
        // any quorum. Each is listed once and names the replicas that hold it.
        let outcome_record = rig
            .write(&engine_node, Statement::Outcome(outcome.clone()), &[0, 1])
            .await;
        let mint_records = [
            rig.write(&token_node, Statement::Mint(mints[0].clone()), &ALL)
                .await,
            rig.write(&token_node, Statement::Mint(mints[1].clone()), &[2])
                .await,
        ];
        let approval_record = rig
            .write(&token_node, Statement::ApprovalUse(approval.clone()), &ALL)
            .await;
        let revocation_record = rig
            .write(
                &revocation_node,
                Statement::RevocationAccepted(revocation.clone()),
                &ALL,
            )
            .await;

        let before = SystemClock.now();
        rig.export(&rig.config, "first").await.unwrap();
        let after = SystemClock.now();
        let listing = rig.listing("first");

        let members: Vec<_> = listing.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            members,
            [
                "at",
                "custody",
                "deployment",
                "heads",
                "profile",
                "schema",
                "trust_roots_sha256",
                "unverified",
                "verified"
            ]
        );
        assert_eq!(listing["schema"], "tatarusgate/wal-export/v1");
        assert_eq!(listing["deployment"], DEPLOYMENT);
        assert_eq!(listing["profile"], "production");
        assert_eq!(listing["custody"], "hardware");
        assert_eq!(
            listing["trust_roots_sha256"],
            json!(sha256(&rig.authority.root_bytes))
        );
        let at = listing["at"].as_i64().unwrap();
        assert!((before.0..=after.0).contains(&at));
        assert_eq!(listing["unverified"], json!([]));

        // The pod where the certificate names one, and the key where it names none.
        let engine_writer = json!({"workload": engine(), "pod_uid": pod});
        let token_writer = json!({"workload": token_service(), "key_id": token_node.key_id});
        let revocation_writer =
            json!({"workload": revocation_service(), "key_id": revocation_node.key_id});
        let mut listed_mints = [
            (&mint_records[0], ALL.as_slice(), &mints[0]),
            (&mint_records[1], &[2], &mints[1]),
        ];
        listed_mints.sort_by_key(|(record, ..)| record.digest());
        let [first_mint, second_mint] = listed_mints.map(|(record, on, statement)| {
            listed(
                "mint_record",
                record,
                on,
                &token_writer,
                serde_json::to_value(statement).unwrap(),
            )
        });
        let expected = json!([
            listed(
                "task_grant",
                &grant_record,
                &ALL,
                &engine_writer,
                json!({
                    "operation_id": operation(1),
                    "node": engine(),
                    "time": time,
                    "grant_subject_digest": grant_digest,
                }),
            ),
            listed(
                "dispatch_intent",
                &intent_record,
                &ALL,
                &engine_writer,
                serde_json::to_value(&intent).unwrap(),
            ),
            listed(
                "dispatch_outcome",
                &outcome_record,
                &[0, 1],
                &engine_writer,
                serde_json::to_value(&outcome).unwrap(),
            ),
            first_mint,
            second_mint,
            listed(
                "approval_use",
                &approval_record,
                &ALL,
                &token_writer,
                serde_json::to_value(&approval).unwrap(),
            ),
            listed(
                "revocation_accepted",
                &revocation_record,
                &ALL,
                &revocation_writer,
                serde_json::to_value(&revocation).unwrap(),
            ),
        ]);
        assert_eq!(listing["verified"], expected);

        // What a reviewer joins on: one operation, one request digest, one audience.
        let entries = listing["verified"].as_array().unwrap();
        let of_operation = |kind: &str| {
            let found: Vec<_> = entries
                .iter()
                .filter(|entry| {
                    entry["kind"] == kind
                        && entry["statement"]["operation_id"]
                            == "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001"
                })
                .collect();
            assert_eq!(found.len(), 1, "{kind}");
            &found[0]["statement"]
        };
        let request = "01".repeat(32);
        assert_eq!(of_operation("dispatch_intent")["request_digest"], request);
        assert_eq!(
            of_operation("dispatch_intent")["target"],
            "https://payments.example/v1/pay"
        );
        assert_eq!(of_operation("mint_record")["request_digest"], request);
        assert_eq!(
            of_operation("mint_record")["audience"],
            "https://payments.example/v1"
        );
        assert_eq!(of_operation("dispatch_outcome")["outcome"], "committed");
        assert_eq!(
            of_operation("dispatch_outcome")["backend_reference"],
            "pay_0001"
        );
        assert_eq!(
            of_operation("dispatch_intent")["task_grant_digest"],
            of_operation("task_grant")["grant_subject_digest"]
        );

        // The signed grant stays in the log: no clause, no argument value and no proof.
        let text = fs::read_to_string(rig.path("first").join(RECORDS_FILE)).unwrap();
        for withheld in [
            "acct-1",
            "recipient",
            "cred-1",
            "webauthn",
            "clauses",
            "proof",
            "PRIVATE",
        ] {
            assert!(!text.contains(withheld), "the listing holds {withheld}");
        }

        let heads = listing["heads"].as_object().unwrap();
        assert_eq!(heads.len(), 3);
        for replica in &rig.replicas {
            let head = &heads[replica.identity.as_str()];
            assert_eq!(head["replica"], replica.identity.as_str());
            assert_eq!(head["last_position"], 6);
            assert_eq!(head["dropped_bytes_at_open"], 0);
            assert_eq!(head["conflicts_refused"], 0);
            assert_eq!(head["access_version"], 1);
        }

        // A second export takes a new directory and lists the same records. The heads have
        // not moved: the first export sent the replicas nothing to store.
        rig.export(&rig.config, "second").await.unwrap();
        assert_eq!(rig.listing("second")["verified"], expected);
        assert_eq!(rig.listing("second")["heads"], listing["heads"]);
        assert_eq!(rig.listing("first"), listing);

        // Roots that declare hardware custody refuse the test-environment profile, before
        // anything is read or written.
        let mut relaxed = rig.config.clone();
        relaxed["test_environment_evaluation_custody"] = json!(true);
        let error = rig.refused(&relaxed, "relaxed").await;
        assert!(
            format!("{error:#}").contains("test-environment custody profile"),
            "{error:#}"
        );
        // The member is a flag. Any other value is refused with the configuration.
        relaxed["test_environment_evaluation_custody"] = json!("true");
        let error = rig.refused(&relaxed, "relaxed-text").await;
        assert!(format!("{error:#}").contains("cannot use the configuration"));

        // Every replica must answer. A quorum that could still take writes is not enough.
        let (stop, task) = rig.servers.pop().unwrap();
        stop.send(()).unwrap();
        task.await.unwrap();
        let error = rig.refused(&rig.config, "incomplete").await;
        assert!(format!("{error:#}").contains("could not read Receipt WAL replica"));
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_that_does_not_verify_is_listed_apart_and_fails_the_command_after_the_write() {
        // The replicas admit a writer that the signed access document does not grant.
        let rogue = workload("gateway/sa/rogue");
        let served = grants().allow_writer(rogue.clone(), [StatementKind::DispatchIntent]);
        let rig = Rig::start(KeyCustody::Evaluation, &served).await;
        let engine_node = rig.node(&engine(), None);
        let rogue_node = rig.node(&rogue, None);
        let time = SystemClock.now();
        let intent = intent_at(&engine(), 1, time);
        let kept = rig
            .write(&engine_node, Statement::Intent(intent.clone()), &ALL)
            .await;
        let ungranted = rig
            .write(
                &rogue_node,
                Statement::Intent(intent_at(&rogue, 2, time)),
                &[2],
            )
            .await;

        let error = rig.export(&rig.config, "ungranted").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        let listing = rig.listing("ungranted");
        let engine_writer = json!({"workload": engine(), "key_id": engine_node.key_id});
        assert_eq!(
            listing["verified"],
            json!([listed(
                "dispatch_intent",
                &kept,
                &ALL,
                &engine_writer,
                serde_json::to_value(&intent).unwrap(),
            )])
        );
        assert_eq!(
            listing["unverified"],
            json!([{
                "digest": ungranted.digest(),
                "kind": "dispatch_intent",
                "claimed_operation_id": operation(2),
                "error": "the signing workload may not write this kind of statement",
            }])
        );

        // A reader that pins other roots can verify no chain: every copy is listed apart
        // and nothing is listed as verified.
        let other = Authority::new(KeyCustody::Evaluation, &rig.administrator.public_key());
        let mut config = rig.config.clone();
        config["trust_roots"] = json!(rig.file("other-roots.json", &other.root_bytes));
        config["trust_roots_sha256"] = json!(sha256(&other.root_bytes));
        let error = rig.export(&config, "other-roots").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        let listing = rig.listing("other-roots");
        assert_eq!(listing["verified"], json!([]));
        let mut digests = [kept.digest(), ungranted.digest()];
        digests.sort();
        let unverified = listing["unverified"].as_array().unwrap();
        assert_eq!(unverified.len(), 2);
        for (entry, digest) in unverified.iter().zip(digests) {
            assert_eq!(entry["digest"], json!(digest));
            assert_eq!(entry["kind"], "dispatch_intent");
            assert_eq!(
                entry["error"],
                "no signature verified: 1 from unknown keys, 0 invalid under known keys"
            );
        }
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn roots_that_miss_their_pin_and_a_replica_that_never_answers_are_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        // The file is the right one. The configuration names the digest of another.
        let mut config = rig.config.clone();
        config["trust_roots_sha256"] = json!(digest(1));
        let error = rig.refused(&config, "wrong-pin").await;
        assert!(
            matches!(
                error.downcast_ref(),
                Some(tatarus_trust::TrustRootsError::DigestMismatch)
            ),
            "{error:#}"
        );

        // A connection to this port waits in its queue: nobody accepts it. The deadline of
        // the configuration ends the read, long before the deadline of this test.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = rig.config.clone();
        config["replicas"][2]["port"] = json!(silent.local_addr().unwrap().port());
        config["deadline_ms"] = json!(500);
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            rig.refused(&config, "never-answers"),
        )
        .await
        .expect("the read outlived its deadline");
        assert!(
            matches!(
                error.downcast_ref(),
                Some(tatarus_wal::UnionError::Transport { .. })
            ),
            "{error:#}"
        );
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_record_signed_for_the_test_environment_profile_verifies_under_that_profile_alone() {
        // An isolated annotation rehearsal: evaluation roots, and replicas and writers that
        // chose the test-environment profile. The reader chooses its own.
        let rig = Rig::start_for(KeyCustody::Evaluation, &grants(), true).await;
        assert!(rig.profile.is_test_environment());
        let engine_node = rig.node(&engine(), None);
        let token_node = rig.node(&token_service(), None);
        let time = SystemClock.now();
        // An approved annotation is the one high-impact intent that profile admits.
        let annotation = DispatchIntent {
            tool: ToolName::parse("annotate_record").unwrap(),
            high_impact: true,
            task_grant_digest: Some(digest(8)),
            approval_h: Some(digest(201)),
            ..intent_at(&engine(), 1, time)
        };
        let approval = approval_use_at(1, time, token_node.key_id.clone());
        let outcome = outcome_at(&engine(), 1, time);
        let annotation_record = rig
            .write(&engine_node, Statement::Intent(annotation.clone()), &ALL)
            .await;
        let approval_record = rig
            .write(&token_node, Statement::ApprovalUse(approval.clone()), &ALL)
            .await;
        // An outcome is not high-impact, so it is signed alike under either profile.
        let outcome_record = rig
            .write(&engine_node, Statement::Outcome(outcome.clone()), &ALL)
            .await;
        let engine_writer = json!({"workload": engine(), "key_id": engine_node.key_id});
        let token_writer = json!({"workload": token_service(), "key_id": token_node.key_id});
        let listed_outcome = listed(
            "dispatch_outcome",
            &outcome_record,
            &ALL,
            &engine_writer,
            serde_json::to_value(&outcome).unwrap(),
        );

        // The strict reader, which is the default, lists the two high-impact records apart
        // and fails after the write. The listing says which profile it read under, and that
        // the roots are for evaluation under either one.
        let error = rig.export(&rig.config, "strict").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        let strict = rig.listing("strict");
        assert_eq!(strict["profile"], "production");
        assert_eq!(strict["custody"], "evaluation");
        assert_eq!(strict["verified"], json!([listed_outcome.clone()]));
        let refused = "a high-impact statement was signed under evaluation custody";
        assert_eq!(
            strict["unverified"],
            json!([
                {
                    "digest": annotation_record.digest(),
                    "kind": "dispatch_intent",
                    "claimed_operation_id": operation(1),
                    "error": refused,
                },
                {
                    "digest": approval_record.digest(),
                    "kind": "approval_use",
                    "claimed_operation_id": operation(1),
                    "error": refused,
                },
            ])
        );

        // The reader that opts in verifies all three, and its listing says so.
        let mut config = rig.config.clone();
        config["test_environment_evaluation_custody"] = json!(true);
        rig.export(&config, "rehearsal").await.unwrap();
        let rehearsal = rig.listing("rehearsal");
        assert_eq!(rehearsal["profile"], "test-environment");
        assert_eq!(rehearsal["custody"], "evaluation");
        assert_eq!(rehearsal["unverified"], json!([]));
        assert_eq!(
            rehearsal["verified"],
            json!([
                listed(
                    "dispatch_intent",
                    &annotation_record,
                    &ALL,
                    &engine_writer,
                    serde_json::to_value(&annotation).unwrap(),
                ),
                listed_outcome,
                listed(
                    "approval_use",
                    &approval_record,
                    &ALL,
                    &token_writer,
                    serde_json::to_value(&approval).unwrap(),
                ),
            ])
        );
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replica_that_reports_damage_fails_the_command_after_the_write() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let node = rig.node(&engine(), None);
        let time = SystemClock.now();
        let kept = rig
            .write(
                &node,
                Statement::Intent(intent_at(&engine(), 1, time)),
                &ALL,
            )
            .await;
        // Another intent for the same operation. The first replica refuses it and counts
        // the contradiction.
        let contradiction = node
            .signer
            .sign(
                &Statement::Intent(DispatchIntent {
                    request_digest: digest(9),
                    ..intent_at(&engine(), 1, time)
                }),
                &SystemClock,
            )
            .unwrap();
        let refusal = node
            .transport
            .append(&rig.replicas[0], &contradiction, soon())
            .await;
        assert!(matches!(refusal, Err(TransportError::Refused(_))));

        let error = rig.export(&rig.config, "damaged").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        let listing = rig.listing("damaged");
        assert_eq!(listing["unverified"], json!([]));
        let verified = listing["verified"].as_array().unwrap();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0]["digest"], json!(kept.digest()));
        let conflicts = |n: usize| {
            listing["heads"][rig.replicas[n].identity.as_str()]["conflicts_refused"].clone()
        };
        assert_eq!(conflicts(0), 1);
        assert_eq!(conflicts(1), 0);
        assert_eq!(conflicts(2), 0);
        // The failed command retried nothing and repaired nothing: a second run finds the
        // replicas as the first did, and fails the same way.
        let error = rig.export(&rig.config, "damaged-again").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        assert_eq!(rig.listing("damaged-again")["heads"], listing["heads"]);
        assert_eq!(
            rig.listing("damaged-again")["verified"],
            listing["verified"]
        );
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replica_that_cut_its_log_when_it_opened_fails_the_command_after_the_write() {
        // The log of the second replica ends in the start of a frame, as a crash leaves it.
        let torn = [200, 3, 0, 0, 9, 9, 9, 9, 1, 2, 3];
        let dir = private_tempdir();
        let log = dir.path().join("wal-1");
        drop(WalStore::open(&log, tatarus_wal::store::default_log_options()).unwrap());
        let segment = fs::read_dir(&log)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .max()
            .unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(segment)
            .unwrap()
            .write_all(&torn)
            .unwrap();
        let rig = Rig::start_in(dir, KeyCustody::Evaluation, &grants(), false).await;
        let node = rig.node(&engine(), None);
        let intent = Statement::Intent(intent_at(&engine(), 1, SystemClock.now()));
        rig.write(&node, intent, &ALL).await;

        let error = rig.export(&rig.config, "cut").await.unwrap_err();
        assert!(error.to_string().contains("records.json"), "{error}");
        let listing = rig.listing("cut");
        assert_eq!(listing["unverified"], json!([]));
        assert_eq!(listing["verified"].as_array().unwrap().len(), 1);
        for (n, dropped) in [(0, 0), (1, torn.len()), (2, 0)] {
            let head = &listing["heads"][rig.replicas[n].identity.as_str()];
            assert_eq!(head["dropped_bytes_at_open"], dropped, "replica {n}");
            assert_eq!(head["conflicts_refused"], 0, "replica {n}");
        }
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_configuration_with_an_unknown_field_or_a_budget_out_of_range_is_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        // The fields of `reconcile-wal` that this command must not have, and a time.
        for (field, value) in [
            ("checkpoint_key", json!("/nonexistent")),
            ("witness_dir", json!("/nonexistent")),
            ("receipt_stream", json!("/nonexistent")),
            ("as_of", json!(0)),
        ] {
            let mut config = rig.config.clone();
            config[field] = value;
            let error = rig.refused(&config, field).await;
            assert!(
                matches!(error.downcast_ref(), Some(ParseAsError::Decode(_))),
                "{field}: {error}"
            );
        }
        let mut config = rig.config.clone();
        config["identity"]["extra"] = json!(true);
        let error = rig.refused(&config, "nested-identity").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(ParseAsError::Decode(_))
        ));
        let mut config = rig.config.clone();
        config["replicas"][0]["extra"] = json!(true);
        let error = rig.refused(&config, "nested-replica").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(ParseAsError::Decode(_))
        ));
        let mut config = rig.config.clone();
        assert!(
            config
                .as_object_mut()
                .unwrap()
                .remove("state_dir")
                .is_some()
        );
        let error = rig.refused(&config, "missing").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(ParseAsError::Decode(_))
        ));
        // One member written twice, with the same value.
        let text = String::from_utf8(canonical_bytes_of(&rig.config).unwrap()).unwrap();
        let twice = text.replacen('{', r#"{"deployment":"export-deployment","#, 1);
        let error = run(Args {
            config: rig.file("twice.config.json", twice.as_bytes()),
            output: rig.path("twice"),
        })
        .await
        .unwrap_err();
        assert!(matches!(error.downcast_ref(), Some(ParseAsError::Parse(_))));
        assert!(!rig.path("twice").exists());

        for (field, value) in [
            ("max_copies", 0),
            ("max_copies", 10_001),
            ("deadline_ms", 0),
            ("deadline_ms", 120_001),
        ] {
            let mut config = rig.config.clone();
            config[field] = json!(value);
            let error = rig.refused(&config, &format!("{field}-{value}")).await;
            assert!(
                error
                    .to_string()
                    .contains("invalid scan budget or deadline"),
                "{field} {value}: {error}"
            );
        }
        // The configuration itself is good: only the changes above were refused.
        rig.export(&rig.config, "good").await.unwrap();
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_configured_membership_that_differs_from_the_signed_one_is_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let peers = rig.config["replicas"].as_array().unwrap().clone();
        let mut stranger = peers[2].clone();
        stranger["identity"] = json!(workload("wal/sa/replica-9"));
        for (name, replicas) in [
            ("subset", json!([peers[0], peers[1]])),
            ("repeated", json!([peers[0], peers[1], peers[1]])),
            ("padded", json!([peers[0], peers[1], peers[2], peers[2]])),
            ("stranger", json!([peers[0], peers[1], stranger])),
            (
                "guest",
                json!([peers[0], peers[1], peers[2], stranger.clone()]),
            ),
            ("none", json!([])),
        ] {
            let mut config = rig.config.clone();
            config["replicas"] = replicas;
            let error = rig.refused(&config, name).await;
            assert!(
                error.to_string().contains("complete signed membership"),
                "{name}: {error}"
            );
        }
        // The whole membership, with the addresses of two members exchanged. Each of the two
        // answers under its own name, which is not the name configured for its address.
        let mut config = rig.config.clone();
        config["replicas"] = json!([
            {"host": peers[0]["host"], "port": peers[1]["port"], "identity": peers[0]["identity"]},
            {"host": peers[1]["host"], "port": peers[0]["port"], "identity": peers[1]["identity"]},
            peers[2],
        ]);
        let error = rig.refused(&config, "exchanged").await;
        assert!(
            format!("{error:#}").contains("not the expected server"),
            "{error:#}"
        );
        rig.export(&rig.config, "good").await.unwrap();
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_identity_that_is_not_the_enrolled_reader_is_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        // A workload of the deployment with a good certificate and no grant to read.
        let mut config = rig.config.clone();
        config["identity"] = rig.identity_files("engine", &engine());
        let error = rig.refused(&config, "writer").await;
        assert!(
            error.to_string().contains("not the enrolled reader"),
            "{error}"
        );
        // The reader's name over that workload's certificate.
        config["identity"]["spiffe_id"] = json!(reader());
        let error = rig.refused(&config, "borrowed-name").await;
        assert!(
            error.to_string().contains("not the enrolled reader"),
            "{error}"
        );
        // The reader's certificate under another name.
        let mut config = rig.config.clone();
        config["identity"]["spiffe_id"] = json!(engine());
        let error = rig.refused(&config, "other-name").await;
        assert!(
            error.to_string().contains("not the enrolled reader"),
            "{error}"
        );
        rig.export(&rig.config, "good").await.unwrap();
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_audit_reader_cannot_be_a_writer_resolver_or_replica() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let replica = &rig.replicas[0].identity;
        for (name, version, access) in [
            (
                "writer-reader",
                2,
                grants().allow_writer(reader(), [StatementKind::MintRecord]),
            ),
            ("resolver-reader", 3, grants().allow_resolver(reader())),
            ("replica-reader", 4, grants().allow_reader(replica.clone())),
        ] {
            let mut config = rig.config.clone();
            if name == "replica-reader" {
                config["identity"] = rig.identity_files("replica", replica);
            }
            let path = rig.access_file_with(&format!("{name}.json"), version, DEPLOYMENT, &access);
            config["access"] = json!(path);
            let error = rig.refused(&config, name).await;
            assert!(
                error.to_string().contains("not the enrolled reader"),
                "{name}: {error:#}"
            );
        }
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_existing_output_and_one_inside_the_state_directory_are_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        // An existing directory is never written into, even an empty one.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(rig.path("taken"))
            .unwrap();
        let error = rig.export(&rig.config, "taken").await.unwrap_err();
        assert!(error.to_string().contains("already exists"), "{error}");
        assert_eq!(fs::read_dir(rig.path("taken")).unwrap().count(), 0);
        // A link is not followed to a place that does not exist yet, however it is written.
        symlink(rig.path("elsewhere"), rig.path("link")).unwrap();
        for name in ["link", "link/"] {
            let error = rig.export(&rig.config, name).await.unwrap_err();
            assert!(
                error.to_string().contains("already exists"),
                "{name}: {error}"
            );
            assert!(!rig.path("elsewhere").exists(), "{name}");
        }

        let error = rig.refused(&rig.config, "state/export").await;
        assert!(
            error.to_string().contains("outside the state directory"),
            "{error}"
        );
        // The same place through a link.
        symlink(rig.path("state"), rig.path("detour")).unwrap();
        let error = rig.refused(&rig.config, "detour/export").await;
        assert!(
            error.to_string().contains("outside the state directory"),
            "{error}"
        );
        let error = run(Args {
            config: rig.file(
                "relative.config.json",
                &canonical_bytes_of(&rig.config).unwrap(),
            ),
            output: PathBuf::from("relative-export"),
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("absolute path"), "{error}");
        assert!(!Path::new("relative-export").exists());

        rig.export(&rig.config, "good").await.unwrap();
        // The state directory holds the version guard and its lock: no witness, no pin.
        let mut state: Vec<_> = fs::read_dir(rig.path("state"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        state.sort();
        assert_eq!(state, ["access-versions.json", "access-versions.json.lock"]);
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_access_document_of_another_deployment_and_a_rolled_back_one_are_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        // The same membership and grants, signed for another deployment.
        let mut config = rig.config.clone();
        config["access"] = json!(rig.access_file("other-access.json", 1, "other-deployment"));
        let error = rig.refused(&config, "other-document").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(AccessDocumentError::OtherDeployment)
        ));
        // This deployment's document under another deployment's name.
        let mut config = rig.config.clone();
        config["deployment"] = json!("other-deployment");
        let error = rig.refused(&config, "other-name").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(AccessDocumentError::OtherDeployment)
        ));

        // Version 2 is accepted. From then on version 1 is a rollback, whatever it grants.
        let second = rig.access_file("access-2.json", 2, DEPLOYMENT);
        rig.reload(&ALL, &second);
        let mut config = rig.config.clone();
        config["access"] = json!(second);
        rig.export(&config, "newer").await.unwrap();
        let error = rig.refused(&rig.config, "rolled-back").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(AccessDocumentError::Version(_))
        ));
        // Another document under the number 2 is not the one accepted, whoever signed it.
        let wider = grants().allow_reader(engine());
        let mut other = rig.config.clone();
        other["access"] = json!(rig.access_file_with("access-2b.json", 2, DEPLOYMENT, &wider));
        let error = rig.refused(&other, "same-number").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(AccessDocumentError::Version(
                RollbackError::ConflictingDigest { .. }
            ))
        ));
        // A run that finds the guard held does not wait for it.
        let held = VersionGuard::open(&rig.path("state").join(VERSIONS_FILE)).unwrap();
        let error = rig.refused(&config, "held").await;
        assert!(matches!(error.downcast_ref(), Some(RollbackError::Locked)));
        drop(held);
        rig.export(&config, "newer-again").await.unwrap();
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_replica_that_applies_another_access_document_is_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let node = rig.node(&engine(), None);
        rig.write(
            &node,
            Statement::Intent(intent_at(&engine(), 1, SystemClock.now())),
            &ALL,
        )
        .await;
        rig.export(&rig.config, "same-document").await.unwrap();
        let with = |access: &Path| {
            let mut config = rig.config.clone();
            config["access"] = json!(access);
            config
        };
        let refused = |error: anyhow::Error| {
            assert!(
                error.to_string().contains("another access document"),
                "{error}"
            );
        };

        // Replicas under the same identities that apply the document of another deployment.
        // Every record they hold would verify. The listing would carry the wrong name.
        let theirs = rig.access_file("theirs.json", 1, "other-deployment");
        rig.reload(&ALL, &theirs);
        refused(rig.refused(&rig.config, "their-replicas").await);

        // The replicas apply version 2 and the reader was given version 1.
        let second = rig.access_file("access-2.json", 2, DEPLOYMENT);
        rig.reload(&ALL, &second);
        refused(rig.refused(&rig.config, "old-copy").await);
        rig.export(&with(&second), "second").await.unwrap();

        // The reader was given version 3 and one replica has not reloaded.
        let third = rig.access_file("access-3.json", 3, DEPLOYMENT);
        rig.reload(&[0, 1], &third);
        let error = rig.refused(&with(&third), "one-behind").await;
        let text = error.to_string();
        assert!(
            text.contains("replica-2 applies another access document (version 2)")
                && text.contains("given (version 3)"),
            "{text}"
        );
        rig.reload(&[2], &third);
        rig.export(&with(&third), "third").await.unwrap();
        for head in rig.listing("third")["heads"].as_object().unwrap().values() {
            assert_eq!(head["access_version"], 3);
        }
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unsafe_files_and_directories_are_refused() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let restrict = |path: &Path, mode: u32| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        let path_of = |member: &serde_json::Value| PathBuf::from(member.as_str().unwrap());

        // The state directory: reached through a link, or open to its group.
        symlink(rig.path("state"), rig.path("state-link")).unwrap();
        let mut config = rig.config.clone();
        config["state_dir"] = json!(rig.path("state-link"));
        let error = rig.refused(&config, "state-link-export").await;
        assert!(format!("{error:#}").contains("owner-only"), "{error:#}");
        restrict(&rig.path("state"), 0o750);
        let error = rig.refused(&rig.config, "state-group").await;
        assert!(format!("{error:#}").contains("owner-only"), "{error:#}");
        restrict(&rig.path("state"), 0o700);

        // The configuration, the roots and the access document are not read through a
        // link, and not when group or others could have written them.
        let config_file = rig.file(
            "linked.config.json",
            &canonical_bytes_of(&rig.config).unwrap(),
        );
        symlink(&config_file, rig.path("config-link")).unwrap();
        let error = run(Args {
            config: rig.path("config-link"),
            output: rig.path("config-link-export"),
        })
        .await
        .unwrap_err();
        assert_eq!(error.downcast_ref(), Some(&Errno::LOOP));
        assert!(!rig.path("config-link-export").exists());
        for member in ["trust_roots", "access"] {
            let file = path_of(&rig.config[member]);
            let link = rig.path(&format!("{member}-link"));
            symlink(&file, &link).unwrap();
            let mut config = rig.config.clone();
            config[member] = json!(link);
            let error = rig.refused(&config, &format!("{member}-linked")).await;
            assert_eq!(error.downcast_ref(), Some(&Errno::LOOP), "{member}");
            restrict(&file, 0o660);
            let error = rig
                .refused(&rig.config, &format!("{member}-writable"))
                .await;
            assert!(
                format!("{error:#}").contains("protected from group and other writes"),
                "{member}: {error:#}"
            );
            restrict(&file, 0o600);
        }
        // A pipe in place of an input is refused at once: nothing waits for a writer. The
        // first check fails instead of hanging if that ever changes.
        let pipe = rig.path("pipe");
        mknodat(CWD, &pipe, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let (done, waited) = std::sync::mpsc::channel();
        let input = pipe.clone();
        std::thread::spawn(move || done.send(read(&input, 1024).map(|_| ())));
        let outcome = waited
            .recv_timeout(Duration::from_secs(10))
            .expect("a pipe made the read wait");
        assert!(
            outcome
                .unwrap_err()
                .to_string()
                .contains("expected a regular file")
        );
        for member in ["trust_roots", "access"] {
            let mut config = rig.config.clone();
            config[member] = json!(pipe);
            let error = rig.refused(&config, &format!("{member}-pipe")).await;
            assert!(
                format!("{error:#}").contains("expected a regular file"),
                "{member}: {error:#}"
            );
        }
        for member in ["certificate_chain", "private_key", "trust_bundle"] {
            let mut config = rig.config.clone();
            config["identity"][member] = json!(pipe);
            let name = format!("{member}-pipe");
            let error = tokio::time::timeout(Duration::from_secs(10), rig.refused(&config, &name))
                .await
                .unwrap_or_else(|_| panic!("a pipe at {member} made the export wait"));
            assert!(
                matches!(error.downcast_ref(), Some(IdentityError::NotAFile { .. })),
                "{member}: {error:#}"
            );
        }
        // The private key of the identity is the owner's alone. The refusal names the file
        // and its mode, and nothing the file holds.
        let key_file = path_of(&rig.config["identity"]["private_key"]);
        restrict(&key_file, 0o640);
        let error = rig.refused(&rig.config, "key-group").await;
        assert!(matches!(
            error.downcast_ref(),
            Some(IdentityError::KeyFilePermissions { mode: 0o640, .. })
        ));
        let text = format!("{error:#}");
        assert!(
            !text.contains("BEGIN") && !text.contains("PRIVATE KEY"),
            "the refusal quotes the key file"
        );
        restrict(&key_file, 0o600);

        rig.export(&rig.config, "good").await.unwrap();
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scan_bytes_count_the_same_signed_record_on_every_replica() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let node = rig.node(&revocation_service(), None);
        let statement = Statement::RevocationAccepted(revocation_at(SystemClock.now()));
        let record = rig.write(&node, statement, &ALL).await;
        let entry = json!({
            "envelope": record.envelope(),
            "node_chain": record.chain().unwrap().as_ref(),
        });
        let bytes = canonical_bytes_of(&entry).unwrap().len();
        let total = bytes.checked_mul(ALL.len()).unwrap();
        let mut config = rig.config.clone();
        config["large_scan_max_bytes"] = json!(total.checked_sub(1).unwrap());
        let error = rig.refused(&config, "one-byte-short").await;
        assert!(error.to_string().contains("byte budget"), "{error}");
        config["large_scan_max_bytes"] = json!(total);
        rig.export(&config, "exact").await.unwrap();
        let listing = rig.listing("exact");
        assert_eq!(listing["verified"][0]["replicas"], replicas(&ALL));
        rig.stop().await;
    }

    // Populate real stores directly so preparing 10,002 copies does not
    // require 10,002 TLS handshakes. Both CLI reads use the actual servers.
    async fn seed_large_scan(rig: &Rig) {
        let node = rig.node(&revocation_service(), None);
        let mut writes = tokio::task::JoinSet::new();
        for sequence in 1_u64..=3334 {
            let statement = Statement::RevocationAccepted(RevocationAccepted {
                sequence,
                entry_digest: sha256(&sequence.to_be_bytes()),
                ..revocation_at(SystemClock.now())
            });
            let record = node.signer.sign(&statement, &SystemClock).unwrap();
            let chain = record.chain().unwrap();
            let verified = record
                .verify_with_chain(chain, &rig.authority.roots, SystemClock.now())
                .unwrap();
            for store in &rig.stores {
                let store = store.clone();
                let copy = verified.clone();
                writes.spawn(async move { store.append(&copy).await.unwrap() });
            }
            if writes.len() >= 96 {
                while let Some(result) = writes.join_next().await {
                    assert!(!result.unwrap().duplicate);
                }
            }
        }
        while let Some(result) = writes.join_next().await {
            assert!(!result.unwrap().duplicate);
        }
    }

    fn configure_reconciliation(rig: &Rig, config: &mut serde_json::Value, witness: &Path) {
        let key = rig.authority.checkpoint_key.to_pkcs8().unwrap();
        let removed = config.as_object_mut().unwrap().remove("state_dir");
        assert!(removed.is_some());
        config["witness_dir"] = json!(witness);
        config["checkpoint_key"] = json!(rig.file("checkpoint.key", &key));
        config["receipt_stream"] = json!(rig.file("receipts.json", b"[]"));
    }

    async fn reconcile(rig: &Rig, config: &serde_json::Value, name: &str) -> Result<()> {
        let file = rig.file(&format!("{name}.json"), &canonical_bytes_of(config)?);
        let output = rig.path(name);
        let parsed = crate::Args::try_parse_from([
            "tatarusctl",
            "reconcile-wal",
            "--config",
            file.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--initialize",
        ])?;
        let crate::Command::ReconcileWal(args) = parsed.command else {
            bail!("expected reconcile-wal");
        };
        crate::reconcile::run(args).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_receipts_are_reported_once_per_operation_across_findings_and_mints() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let gateway = rig.node(&engine(), None);
        let issuer = rig.node(&token_service(), None);
        let time = SystemClock
            .now()
            .minus(tatarus_wal::reconcile::RECEIPT_GRACE);
        // Operation 1 has an outcome and two mints, operation 2 only two mints.
        // The first already has a WAL finding. The second needs a mint alert.
        for op in [1, 2] {
            let intent = Statement::Intent(intent_at(&engine(), op, time));
            rig.write(&gateway, intent, &[0]).await;
        }
        let outcome = Statement::Outcome(outcome_at(&engine(), 1, time));
        rig.write(&gateway, outcome, &[0]).await;
        for (token, op) in [(1, 1), (2, 1), (3, 2), (4, 2)] {
            let mint = Statement::Mint(mint_at(token, Some(op), time));
            rig.write(&issuer, mint, &[0]).await;
        }
        let witness = private_tempdir();
        let mut config = rig.config.clone();
        configure_reconciliation(&rig, &mut config, witness.path());
        let error = reconcile(&rig, &config, "missing").await.unwrap_err();
        assert!(error.to_string().contains("discrepancies"), "{error}");
        let file = rig.path("missing/report.json");
        let report: serde_json::Value = json(&file, EXPORT_LIMIT).unwrap();
        let alerts: Vec<_> = report["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|alert| alert["kind"] == "request_without_receipt")
            .collect();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0]["operation_id"], json!(operation(1)));
        assert!(alerts[0]["jti"].is_null());
        assert_eq!(alerts[1]["operation_id"], json!(operation(2)));
        assert!(alerts[1]["jti"].is_string());
        assert_eq!(report["findings"][0]["kind"], "CommittedWithoutReceipt");
        assert_eq!(
            fs::read(file).unwrap(),
            canonical_bytes_of(&report).unwrap()
        );
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn both_commands_verify_over_ten_thousand_copies_without_a_partial_witness() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        seed_large_scan(&rig).await;
        let mut config = rig.config.clone();
        config["max_copies"] = json!(10_002);
        config["large_scan_max_bytes"] = json!(128 * 1024 * 1024);
        config["deadline_ms"] = json!(600_000);
        rig.export(&config, "large").await.unwrap();
        let listing = rig.listing("large");
        assert_eq!(listing["verified"].as_array().unwrap().len(), 3334);
        assert_eq!(listing["unverified"], json!([]));

        let witness = private_tempdir();
        configure_reconciliation(&rig, &mut config, witness.path());
        config["max_copies"] = json!(10_001);
        let error = reconcile(&rig, &config, "short").await.unwrap_err();
        assert!(error.to_string().contains("record budget"), "{error}");
        assert!(!rig.path("short").exists());
        assert!(!witness.path().join("current.json").exists());
        config["max_copies"] = json!(10_002);
        reconcile(&rig, &config, "full").await.unwrap();
        assert!(rig.path("full/checkpoint.json").exists());
        assert!(witness.path().join("current.json").exists());
        rig.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_listing_over_a_limit_is_refused_and_nothing_is_written() {
        let rig = Rig::start(KeyCustody::Evaluation, &grants()).await;
        let node = rig.node(&engine(), None);
        let time = SystemClock.now();
        for n in [1, 2] {
            rig.write(
                &node,
                Statement::Intent(intent_at(&engine(), n, time)),
                &ALL,
            )
            .await;
        }
        let config_file = rig.file(
            "limit.config.json",
            &canonical_bytes_of(&rig.config).unwrap(),
        );
        let error = run_within(
            Args {
                config: config_file,
                output: rig.path("too-large"),
            },
            1024,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("byte limit"), "{error}");
        assert!(!rig.path("too-large").exists());
        // Six copies are held and the budget counts every one.
        let mut config = rig.config.clone();
        config["max_copies"] = json!(5);
        let error = rig.refused(&config, "over-budget").await;
        assert!(format!("{error:#}").contains("record budget"), "{error:#}");
        config["max_copies"] = json!(6);
        rig.export(&config, "within-budget").await.unwrap();
        config["max_copies"] = json!(10_001);
        config["deadline_ms"] = json!(120_001);
        config["capacity_plan"] = json!({"memory_bytes":536870912,"receipt_stream_bytes":16777216,
            "receipt_events":10000,"output_bytes":16777216});
        rig.export(&config, "planned-budget").await.unwrap();
        assert_eq!(
            rig.listing("planned-budget")["verified"],
            rig.listing("within-budget")["verified"]
        );
        config["capacity_plan"]["memory_bytes"] = json!(tatarus_wal::SCAN_FIXED_BYTES);
        let error = rig.refused(&config, "byte-budget-exhausted").await;
        assert!(
            format!("{error:#}").contains("retained-byte budget"),
            "{error:#}"
        );
        assert_eq!(
            rig.listing("within-budget")["verified"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Reserving one of seven copies admits the same complete listing.
        let mut config = rig.config.clone();
        config["max_copies"] = json!(7);
        config["require_free_copies"] = json!(1);
        rig.export(&config, "with-headroom").await.unwrap();
        assert_eq!(
            rig.listing("with-headroom")["verified"],
            rig.listing("within-budget")["verified"]
        );

        config["require_free_copies"] = json!(2);
        let error = rig.refused(&config, "insufficient-headroom").await;
        assert!(error.to_string().contains("record budget"), "{error:#}");
        assert!(!rig.path("insufficient-headroom").exists());
        rig.stop().await;
    }
}
