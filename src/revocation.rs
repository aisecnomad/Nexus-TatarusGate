//! Signed local revocation statements and the gateway freshness ladder.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub use crate::signed::{Head, Record, monotonic_ns};
use crate::signed::{Journal, MAX_SAFE_INTEGER, canonical, sha256, validate_id, verify_signature};
pub use tatarus_revocation::{Freshness, Operation, RevocationView};

const RECORD_DOMAIN: &str = "nexus-tatarusgate/revocation-entry/v1";
const HEARTBEAT_DOMAIN: &str = "nexus-tatarusgate/revocation-heartbeat/v1";
const ACK_DOMAIN: &str = "nexus-tatarusgate/revocation-ack/v1";
const MAX_ENTRIES: usize = 10_000;
const MAX_CLOCK_SKEW_MS: u64 = 500;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Tenant,
    Transaction,
    Workload,
    Instance,
    User,
    LogicalAgent,
    Tool,
    Backend,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub tenant: String,
    pub kind: Kind,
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kill {
    pub selector: Selector,
    pub owner: String,
    pub reason_code: String,
}

impl Kill {
    fn validate(&self) -> Result<()> {
        self.selector.validate()?;
        validate_id(&self.owner)?;
        validate_id(&self.reason_code)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KillRequest {
    pub cluster: String,
    pub authority_key: [u8; 32],
    pub kill: Kill,
    /// Generate a new unpredictable challenge for each request.
    pub challenge: [u8; 32],
}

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
    pub head: Head,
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
    pub fn verify(self, request: &KillRequest, key: &VerifyingKey) -> Result<Record<Kill>> {
        request.kill.validate()?;
        ensure!(
            self.body.domain == ACK_DOMAIN
                && self.body.cluster == request.cluster
                && request.authority_key == key.to_bytes(),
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

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    body: HeartbeatBody,
    signature: String,
}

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

pub fn unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub struct Authority {
    cluster: String,
    journal: Journal<Kill>,
    entries: Vec<Record<Kill>>,
    revoked: HashSet<Selector>,
}

fn contains_head(entries: &[Record<Kill>], head: &Head) -> bool {
    if head.sequence == 0 {
        return head.hash.is_none();
    }
    usize::try_from(head.sequence - 1)
        .ok()
        .and_then(|index| entries.get(index))
        .is_some_and(|entry| head.hash.as_ref() == Some(&entry.hash))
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
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    pub fn open(path: &Path, cluster: &str, key: SigningKey) -> Result<Self> {
        Self::open_with_checkpoint(path, cluster, key, None)
    }

    /// Verify the journal includes an independently trusted head before serving.
    /// Entries appended after the checkpoint are replayed and verified normally.
    pub fn open_with_checkpoint(
        path: &Path,
        cluster: &str,
        key: SigningKey,
        checkpoint: Option<&Head>,
    ) -> Result<Self> {
        if let Some(checkpoint) = checkpoint {
            ensure!(
                checkpoint.is_checkpoint(MAX_ENTRIES),
                "invalid revocation checkpoint"
            );
        }
        let mut entries = Vec::new();
        let journal = Journal::open(
            path,
            RECORD_DOMAIN,
            cluster,
            key,
            MAX_ENTRIES,
            false,
            |record: Record<Kill>| {
                record.body.payload.validate()?;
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
        let revoked: HashSet<_> = entries
            .iter()
            .map(|record| record.body.payload.selector.clone())
            .collect();
        ensure!(revoked.len() == entries.len(), "duplicate kill in journal");
        Ok(Self {
            cluster: cluster.into(),
            journal,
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
        self.journal.signing_key()?;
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
                && self.journal.signing_key()?.verifying_key().to_bytes() == request.authority_key,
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
        let signature = hex::encode(
            self.journal
                .signing_key()?
                .sign(&canonical(&body)?)
                .to_bytes(),
        );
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
        let body = HeartbeatBody {
            domain: HEARTBEAT_DOMAIN.into(),
            cluster: self.cluster.clone(),
            head: self.journal.head().clone(),
            issued_unix_ms: now_unix_ms,
            pull_challenge,
        };
        let signature = hex::encode(
            self.journal
                .signing_key()?
                .sign(&canonical(&body)?)
                .to_bytes(),
        );
        Ok(Heartbeat { body, signature })
    }
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Block {
    #[error("revoked")]
    Revoked,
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
    key: VerifyingKey,
    head: Head,
    history: Vec<String>,
    revoked: HashSet<Selector>,
    last_signed_time: u64,
    accepted: Option<AcceptedHeartbeat>,
    pending_checkpoint: Option<Head>,
}

impl Replica {
    pub fn new(cluster: &str, key: VerifyingKey) -> Result<Self> {
        Self::with_checkpoint(cluster, key, None)
    }

    /// Hold freshness until replay reaches the independently trusted checkpoint.
    pub fn with_checkpoint(
        cluster: &str,
        key: VerifyingKey,
        checkpoint: Option<Head>,
    ) -> Result<Self> {
        validate_id(cluster)?;
        if let Some(checkpoint) = &checkpoint {
            ensure!(
                checkpoint.is_checkpoint(MAX_ENTRIES),
                "invalid revocation checkpoint"
            );
        }
        ensure!(!key.is_weak(), "weak revocation verification key");
        Ok(Self {
            cluster: cluster.into(),
            key,
            head: Head::default(),
            history: Vec::new(),
            revoked: HashSet::new(),
            last_signed_time: 0,
            accepted: None,
            pending_checkpoint: checkpoint,
        })
    }

    pub fn head(&self) -> &Head {
        &self.head
    }

    /// Check whether another verified cursor belongs to this replica's history.
    pub fn contains_head(&self, head: &Head) -> bool {
        if head.sequence == 0 {
            return head.hash.is_none();
        }
        usize::try_from(head.sequence - 1)
            .ok()
            .and_then(|index| self.history.get(index))
            .is_some_and(|hash| head.hash.as_ref() == Some(hash))
    }

    /// Suspend freshness on transport loss without discarding verified kills or replay state.
    pub fn require_fresh_heartbeat(&mut self) {
        self.accepted = None;
    }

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
        next.advance(record, RECORD_DOMAIN, &self.cluster, &self.key)?;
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

    pub fn apply_heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        local_unix_ms: u64,
        observed_at: Instant,
    ) -> Result<()> {
        self.accept_heartbeat(heartbeat, local_unix_ms, observed_at, None)
    }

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
        verify_signature(&self.key, &canonical(body)?, &heartbeat.signature)?;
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
