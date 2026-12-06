//! Signed local revocation statements and the gateway freshness ladder.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use tatarus_crypto::{PublicKey, SigningKey};

use crate::local_file;
pub use crate::signed::{Head, Record, monotonic_ns};
use crate::signed::{
    Journal, MAX_SAFE_INTEGER, canonical, repair_torn_tail, require_ed25519, sha256, validate_id,
    verify_signature,
};
pub use tatarus_revocation::{Freshness, Operation, RevocationView};

const RECORD_DOMAIN: &str = "nexus-tatarusgate/revocation-entry/v1";
const HEARTBEAT_DOMAIN: &str = "nexus-tatarusgate/revocation-heartbeat/v1";
const ACK_DOMAIN: &str = "nexus-tatarusgate/revocation-ack/v1";
const MAX_ENTRIES: usize = 10_000;
const MAX_CLOCK_SKEW_MS: u64 = 500;

/// Namespace of an identifier within a tenant's revocation list.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The whole tenant.
    Tenant,
    /// One delegation transaction.
    Transaction,
    /// A logical workload identity.
    Workload,
    /// A concrete workload instance, such as a pod.
    Instance,
    /// An authenticated end user.
    User,
    /// An agent identity across its instances.
    LogicalAgent,
    /// A registered tool.
    Tool,
    /// A registered backend.
    Backend,
}

/// Exact, tenant-scoped match against authenticated request identities.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    /// Tenant namespace used for the match.
    pub tenant: String,
    /// Kind of identity being revoked.
    pub kind: Kind,
    /// Exact identifier in that namespace.
    pub value: String,
}

impl Selector {
    fn validate(&self) -> Result<()> {
        validate_id(&self.tenant)?;
        validate_id(&self.value)?;
        ensure!(
            self.kind != Kind::Tenant || self.tenant == self.value,
            "tenant selector mismatch"
        );
        Ok(())
    }
}

/// Revocation statement committed by the local authority.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kill {
    /// Identity covered by the revocation.
    pub selector: Selector,
    /// Operator identifier recorded with the statement.
    pub owner: String,
    /// Stable operator-supplied reason.
    pub reason_code: String,
}

impl Kill {
    fn validate(&self) -> Result<()> {
        self.selector.validate()?;
        validate_id(&self.owner)?;
        validate_id(&self.reason_code)
    }
}

/// A request to commit a revocation to one pinned authority.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KillRequest {
    /// Identifier of the target authority's cluster.
    pub cluster: String,
    /// Raw Ed25519 verification key pinned by the client.
    pub authority_key: [u8; 32],
    /// Statement the client is submitting.
    pub kill: Kill,
    /// Generate a new unpredictable challenge for each request.
    pub challenge: [u8; 32],
}

/// Signed receipt binding a client request to its durable revocation record.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KillAcknowledgment {
    body: AcknowledgmentBody,
    signature: String,
    record: Record<Kill>,
}

/// Same-host measurement of a newly durable revocation commit.
#[derive(Debug, Serialize)]
pub struct CommitTiming {
    /// Journal head made durable by this commit.
    pub head: Head,
    /// Host-local monotonic clock reading after the sync completed.
    pub monotonic_ns: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgmentBody {
    domain: String,
    cluster: String,
    challenge: [u8; 32],
    request_hash: String,
    committed_sequence: u64,
    committed_hash: String,
}

impl KillAcknowledgment {
    /// Authenticate the reply to this request before returning the durable kill record.
    pub fn verify(self, request: &KillRequest, key: &PublicKey) -> Result<Record<Kill>> {
        request.kill.validate()?;
        ensure!(
            self.body.domain == ACK_DOMAIN
                && self.body.cluster == request.cluster
                && request.authority_key.as_slice() == key.as_bytes(),
            "wrong revocation acknowledgment scope"
        );
        ensure!(
            self.body.challenge == request.challenge
                && self.body.request_hash == sha256(&canonical(&request.kill)?),
            "revocation acknowledgment does not match the request"
        );
        verify_signature(key, &canonical(&self.body)?, &self.signature)?;
        ensure!(
            self.body.committed_sequence == self.record.body.sequence
                && self.body.committed_hash == self.record.hash
                && self.record.body.payload.selector == request.kill.selector,
            "revocation acknowledgment does not match the commit"
        );
        self.record.body.payload.validate()?;
        self.record
            .verify_signed(RECORD_DOMAIN, &request.cluster, key)?;
        Ok(self.record)
    }
}

/// Authority signature over a journal head and its time.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    body: HeartbeatBody,
    signature: String,
}

/// Client-generated challenge that binds a heartbeat to one pull.
pub type PullChallenge = [u8; 32];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatBody {
    domain: String,
    cluster: String,
    head: Head,
    issued_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pull_challenge: Option<PullChallenge>,
}

/// Read the host wall clock as milliseconds since the Unix epoch.
pub fn unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

/// Single writer that replays, persists and signs the local revocation list.
pub struct Authority {
    cluster: String,
    journal: Journal<Kill>,
    freshness_key: SigningKey,
    entries: Vec<Record<Kill>>,
    revoked: HashSet<Selector>,
}

/// Result of a verified repair of the local revocation journal.
#[derive(Debug, Serialize)]
pub struct RepairReport {
    /// Tip of the complete signed history after repair.
    pub head: Head,
    /// Number of bytes removed from the incomplete final line.
    pub removed_bytes: u64,
}

fn verify_distinct_kill(record: &Record<Kill>, revoked: &mut HashSet<Selector>) -> Result<()> {
    record.body.payload.validate()?;
    ensure!(
        revoked.insert(record.body.payload.selector.clone()),
        "duplicate kill in journal"
    );
    Ok(())
}

fn contains_head(entries: &[Record<Kill>], head: &Head) -> bool {
    if head.sequence == 0 {
        return head.hash.is_none();
    }
    usize::try_from(head.sequence)
        .ok()
        .and_then(|sequence| sequence.checked_sub(1))
        .and_then(|index| entries.get(index))
        .is_some_and(|entry| head.hash.as_ref() == Some(&entry.hash))
}

fn require_distinct_keys(entry: &PublicKey, freshness: &PublicKey) -> Result<()> {
    require_ed25519(entry)?;
    require_ed25519(freshness)?;
    ensure!(
        entry != freshness,
        "revocation entry and freshness keys must be distinct"
    );
    Ok(())
}

impl Authority {
    /// Provision an empty journal once. Restart always requires an existing journal.
    pub fn initialize(path: &Path) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .sync_all()?;
        local_file::sync_parent(path)
    }

    /// Verify the complete journal and truncate only an unterminated final line.
    ///
    /// The caller supplies the independently retained checkpoint, including a
    /// recorded empty head when recovering the first append. The existing file
    /// stays exclusively locked until the repair is durable.
    pub fn repair_torn_tail(
        path: &Path,
        cluster: &str,
        key: &PublicKey,
        checkpoint: &Head,
    ) -> Result<RepairReport> {
        let mut revoked = HashSet::new();
        let (head, removed_bytes) = repair_torn_tail(
            path,
            RECORD_DOMAIN,
            cluster,
            key,
            MAX_ENTRIES,
            checkpoint,
            |record| verify_distinct_kill(&record, &mut revoked),
        )?;
        Ok(RepairReport {
            head,
            removed_bytes,
        })
    }

    /// Open an initialized journal using distinct entry and freshness keys.
    pub fn open(
        path: &Path,
        cluster: &str,
        entry_key: SigningKey,
        freshness_key: SigningKey,
    ) -> Result<Self> {
        Self::open_with_checkpoint(path, cluster, entry_key, freshness_key, None)
    }

    /// Verify the journal includes an independently trusted head before serving.
    /// Entries appended after the checkpoint are replayed and verified normally.
    pub fn open_with_checkpoint(
        path: &Path,
        cluster: &str,
        entry_key: SigningKey,
        freshness_key: SigningKey,
        checkpoint: Option<&Head>,
    ) -> Result<Self> {
        require_distinct_keys(&entry_key.public_key(), &freshness_key.public_key())?;
        if let Some(checkpoint) = checkpoint {
            ensure!(
                checkpoint.is_checkpoint(MAX_ENTRIES),
                "invalid revocation checkpoint"
            );
        }
        let mut entries = Vec::new();
        let mut revoked = HashSet::new();
        let journal = Journal::open(
            path,
            RECORD_DOMAIN,
            cluster,
            entry_key,
            MAX_ENTRIES,
            false,
            |record: Record<Kill>| {
                verify_distinct_kill(&record, &mut revoked)?;
                entries.push(record);
                Ok(())
            },
        )?;
        if let Some(checkpoint) = checkpoint {
            ensure!(
                contains_head(&entries, checkpoint),
                "journal does not include the retained revocation checkpoint"
            );
        }
        Ok(Self {
            cluster: cluster.into(),
            journal,
            freshness_key,
            entries,
            revoked,
        })
    }

    /// Returns the existing commit for repeated submission of the same selector.
    pub fn kill(&mut self, kill: Kill) -> Result<Record<Kill>> {
        self.commit_entry(kill, false).map(|(record, _)| record)
    }

    fn commit_entry(&mut self, kill: Kill, measure: bool) -> Result<(Record<Kill>, Option<u64>)> {
        kill.validate()?;
        self.journal.require_healthy()?;
        if self.revoked.contains(&kill.selector) {
            return self
                .entries
                .iter()
                .find(|record| record.body.payload.selector == kill.selector)
                .cloned()
                .map(|record| (record, None))
                .ok_or_else(|| anyhow::anyhow!("revocation index mismatch"));
        }
        let (record, committed_at) = self.journal.append_with_timing(kill, measure)?;
        self.revoked.insert(record.body.payload.selector.clone());
        self.entries.push(record.clone());
        Ok((record, committed_at))
    }

    /// Sign a request-bound reply after the kill has been durably appended or found.
    pub fn commit(&mut self, request: KillRequest) -> Result<KillAcknowledgment> {
        self.commit_with_timing(request, false).map(|(ack, _)| ack)
    }

    /// Optionally measure a new durable commit for the local drill. Retried
    /// requests still receive their original record and yield no new timing.
    pub fn commit_with_timing(
        &mut self,
        request: KillRequest,
        measure: bool,
    ) -> Result<(KillAcknowledgment, Option<CommitTiming>)> {
        ensure!(
            self.cluster == request.cluster
                && self.journal.signing_key()?.public_key().as_bytes()
                    == request.authority_key.as_slice(),
            "kill request does not target this authority"
        );
        request.kill.validate()?;
        let request_hash = sha256(&canonical(&request.kill)?);
        let (record, committed_at) = self.commit_entry(request.kill, measure)?;
        let timing = committed_at.map(|monotonic_ns| CommitTiming {
            head: self.journal.head().clone(),
            monotonic_ns,
        });
        let body = AcknowledgmentBody {
            domain: ACK_DOMAIN.into(),
            cluster: self.cluster.clone(),
            challenge: request.challenge,
            request_hash,
            committed_sequence: record.body.sequence,
            committed_hash: record.hash.clone(),
        };
        let signature = hex::encode(self.journal.signing_key()?.sign(&canonical(&body)?)?);
        Ok((
            KillAcknowledgment {
                body,
                signature,
                record,
            },
            timing,
        ))
    }

    /// A subscriber can resume only from the same verified journal history.
    pub fn can_resume(&self, head: &Head) -> bool {
        contains_head(&self.entries, head)
    }

    /// The cursor is the number of records already verified by the subscriber.
    pub fn entry_after(&self, cursor: u64) -> Result<Option<&Record<Kill>>> {
        let offset = usize::try_from(cursor)?;
        ensure!(
            offset <= self.entries.len(),
            "subscriber cursor is ahead of the journal"
        );
        Ok(self.entries.get(offset))
    }

    /// Sign the durable head for a push subscriber.
    pub fn heartbeat(&self, now_unix_ms: u64) -> Result<Heartbeat> {
        self.sign_heartbeat(now_unix_ms, None)
    }

    /// Bind the signed head to a single pull request.
    pub fn pull_heartbeat(&self, now_unix_ms: u64, challenge: PullChallenge) -> Result<Heartbeat> {
        self.sign_heartbeat(now_unix_ms, Some(challenge))
    }

    fn sign_heartbeat(
        &self,
        now_unix_ms: u64,
        pull_challenge: Option<PullChallenge>,
    ) -> Result<Heartbeat> {
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&now_unix_ms),
            "invalid clock"
        );
        self.journal.require_healthy()?;
        let body = HeartbeatBody {
            domain: HEARTBEAT_DOMAIN.into(),
            cluster: self.cluster.clone(),
            head: self.journal.head().clone(),
            issued_unix_ms: now_unix_ms,
            pull_challenge,
        };
        let signature = hex::encode(self.freshness_key.sign(&canonical(&body)?)?);
        Ok(Heartbeat { body, signature })
    }
}

/// Outcome when a call cannot pass the revocation gate.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Block {
    /// A verified kill matches the call.
    #[error("revoked")]
    Revoked,
    /// The current evidence cannot establish clearance.
    #[error("revocation state cannot authorize this operation")]
    Unavailable,
}

struct AcceptedHeartbeat {
    observed_at: Instant,
    initial_age: Duration,
    signed_unix_ms: u64,
}

/// Holds the verified list independently of the writer. Callers supply selectors
/// and tree liveness from authenticated context and authoritative tree state.
pub struct Replica {
    cluster: String,
    entry_key: PublicKey,
    freshness_key: PublicKey,
    head: Head,
    history: Vec<String>,
    revoked: HashSet<Selector>,
    last_signed_time: u64,
    accepted: Option<AcceptedHeartbeat>,
    pending_checkpoint: Option<Head>,
}

impl Replica {
    /// Start an unverified replica with separate pins for entries and heartbeats.
    pub fn new(cluster: &str, entry_key: PublicKey, freshness_key: PublicKey) -> Result<Self> {
        Self::with_checkpoint(cluster, entry_key, freshness_key, None)
    }

    /// Hold freshness until replay reaches the independently trusted checkpoint.
    pub fn with_checkpoint(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        checkpoint: Option<Head>,
    ) -> Result<Self> {
        validate_id(cluster)?;
        if let Some(checkpoint) = &checkpoint {
            ensure!(
                checkpoint.is_checkpoint(MAX_ENTRIES),
                "invalid revocation checkpoint"
            );
        }
        require_distinct_keys(&entry_key, &freshness_key)?;
        Ok(Self {
            cluster: cluster.into(),
            entry_key,
            freshness_key,
            head: Head::default(),
            history: Vec::new(),
            revoked: HashSet::new(),
            last_signed_time: 0,
            accepted: None,
            pending_checkpoint: checkpoint,
        })
    }

    /// Read the last cursor verified by this replica.
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// Check whether another verified cursor belongs to this replica's history.
    pub fn contains_head(&self, head: &Head) -> bool {
        if head.sequence == 0 {
            return head.hash.is_none();
        }
        usize::try_from(head.sequence)
            .ok()
            .and_then(|sequence| sequence.checked_sub(1))
            .and_then(|index| self.history.get(index))
            .is_some_and(|hash| head.hash.as_ref() == Some(hash))
    }

    /// Invalidate freshness after a failed proof without discarding verified kills or replay state.
    ///
    /// During ordinary transport loss, let the last verified proof age instead.
    pub fn require_fresh_heartbeat(&mut self) {
        self.accepted = None;
    }

    /// Authenticate and apply the next contiguous kill record.
    pub fn apply_entry(&mut self, record: &Record<Kill>) -> Result<()> {
        self.accepted = None;
        record.body.payload.validate()?;
        ensure!(
            self.revoked.len() < MAX_ENTRIES,
            "replica record limit reached"
        );
        let selector = &record.body.payload.selector;
        ensure!(!self.revoked.contains(selector), "duplicate kill");
        let mut next = self.head.clone();
        next.advance(record, RECORD_DOMAIN, &self.cluster, &self.entry_key)?;
        if let Some(checkpoint) = &self.pending_checkpoint
            && next.sequence == checkpoint.sequence
        {
            ensure!(
                &next == checkpoint,
                "entry differs from the retained revocation checkpoint"
            );
            self.pending_checkpoint = None;
        }
        self.head = next;
        self.history.push(record.hash.clone());
        self.revoked.insert(selector.clone());
        Ok(())
    }

    /// Accept a push heartbeat bound to this replica's current head.
    pub fn apply_heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        local_unix_ms: u64,
        observed_at: Instant,
    ) -> Result<()> {
        self.accept_heartbeat(heartbeat, local_unix_ms, observed_at, None)
    }

    /// Accept a heartbeat bound to both this head and the current pull challenge.
    pub fn apply_pull_heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        local_unix_ms: u64,
        observed_at: Instant,
        challenge: PullChallenge,
    ) -> Result<()> {
        self.accept_heartbeat(heartbeat, local_unix_ms, observed_at, Some(challenge))
    }

    fn accept_heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        local_unix_ms: u64,
        observed_at: Instant,
        pull_challenge: Option<PullChallenge>,
    ) -> Result<()> {
        self.accepted = None;
        ensure!(
            self.pending_checkpoint.is_none(),
            "replay has not reached the retained revocation checkpoint"
        );
        let body = &heartbeat.body;
        ensure!(
            body.domain == HEARTBEAT_DOMAIN && body.cluster == self.cluster,
            "wrong heartbeat scope"
        );
        ensure!(
            body.head == self.head,
            "heartbeat head does not match verified replay"
        );
        ensure!(
            body.pull_challenge == pull_challenge,
            "heartbeat does not match the transport or pull challenge"
        );
        ensure!(
            body.issued_unix_ms <= MAX_SAFE_INTEGER && body.issued_unix_ms > self.last_signed_time,
            "non-increasing or invalid heartbeat timestamp"
        );
        verify_signature(&self.freshness_key, &canonical(body)?, &heartbeat.signature)?;
        ensure!(
            local_unix_ms.abs_diff(body.issued_unix_ms) <= MAX_CLOCK_SKEW_MS,
            "heartbeat clock skew"
        );
        self.last_signed_time = body.issued_unix_ms;
        self.accepted = Some(AcceptedHeartbeat {
            observed_at,
            initial_age: Duration::from_millis(local_unix_ms.saturating_sub(body.issued_unix_ms)),
            signed_unix_ms: body.issued_unix_ms,
        });
        Ok(())
    }

    /// Classify the age of the last accepted proof using the local monotonic clock.
    pub fn freshness(&self, now: Instant) -> Freshness {
        let age = self.accepted.as_ref().and_then(|heartbeat| {
            now.checked_duration_since(heartbeat.observed_at)
                .map(|elapsed| heartbeat.initial_age.saturating_add(elapsed))
        });
        Freshness::at_gateway(age)
    }

    /// Build a gate view using selectors and tree start time from authenticated context.
    /// Supply `None` when the tree start time is unavailable or unverified.
    pub fn view(
        &self,
        selectors: &[Selector],
        tree_started_unix_ms: Option<u64>,
        now: Instant,
    ) -> Result<RevocationView, Block> {
        let listed = self.listed(selectors)?;
        let freshness = self.freshness(now);
        let tree_predates_heartbeat = freshness != Freshness::Unverified
            && self
                .accepted
                .as_ref()
                .zip(tree_started_unix_ms)
                .is_some_and(|(heartbeat, start)| (1..heartbeat.signed_unix_ms).contains(&start));
        Ok(RevocationView {
            listed,
            freshness,
            tree_predates_heartbeat,
        })
    }

    fn listed(&self, selectors: &[Selector]) -> Result<bool, Block> {
        if selectors.iter().any(|selector| {
            self.revoked.contains(selector)
                || self.revoked.contains(&Selector {
                    tenant: selector.tenant.clone(),
                    kind: Kind::Tenant,
                    value: selector.tenant.clone(),
                })
        }) {
            return Ok(true);
        }
        if selectors.is_empty()
            || selectors
                .iter()
                .any(|selector| selector.validate().is_err())
        {
            return Err(Block::Unavailable);
        }
        Ok(false)
    }

    /// Success only passes this revocation gate. It grants no application permission.
    pub fn check(
        &self,
        selectors: &[Selector],
        operation: Operation,
        live_tree: bool,
        now: Instant,
    ) -> Result<(), Block> {
        if self.listed(selectors)? {
            return Err(Block::Revoked);
        }
        if self.freshness(now).permits(operation, live_tree) {
            Ok(())
        } else {
            Err(Block::Unavailable)
        }
    }
}
