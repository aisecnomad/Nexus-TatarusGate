//! Signed local revocation statements and the gateway freshness ladder.
//!
//! # Lifecycle of the kill switch
//!
//! The revocation list is a hash-chained journal of signed, numbered records,
//! and that chain is never rewritten. What changes over time is which records
//! are *in force*:
//!
//! - A **persistent** kill (no session cutoff and no bound) stays in force
//!   until the chain ends. It never expires.
//! - A **session cutoff** ([`Kill::session_cutoff`]) blocks trees that began at
//!   or before its cutoff. Such a tree ends at most [`TREE_CEILING_MS`] after
//!   it began, and a token lives no longer than its tree, so the cutoff has
//!   nothing left to block at `cutoff + TREE_CEILING_MS`. It expires
//!   [`EXPIRY_SAFETY_MARGIN_MS`] later, at [`Kill::effective_until_unix_ms`].
//! - A **tree** kill ([`Kill::tree`]) names one delegation transaction and
//!   carries the bound the submitter knows for that tree, plus the same margin.
//!
//! An expired record stays in the chain but leaves the effective set and no
//! longer counts toward [`MAX_ENTRIES`]. Both sides evaluate expiry against
//! the authority's clock: the authority uses its own wall clock, a replica the
//! signed time of its last accepted heartbeat advanced by its monotonic clock.
//! A replica with no accepted heartbeat lets nothing expire.
//!
//! The authority refuses a bounded kill whose bound is already behind its own
//! clock ([`KillAlreadyExpired`]) unless a record in force already covers it.
//! Records for one selector only ever widen what is in force: a replica, and
//! the authority on replay, keep the wider of the statement they hold and a
//! later record for the same selector (see `next_effective_kill`), so a
//! record the authority accepted after compaction dropped an expired one
//! never stops a replica that still holds it.
//!
//! A signed [`Snapshot`] states the effective set at a chain head. A replica
//! that cannot resume from its head, or that refused an entry, installs one
//! and continues from the snapshot head ([`Replica::needs_snapshot`]); it
//! refuses a snapshot dated more than 500 ms (the clock skew it tolerates)
//! ahead of its own clock. The authority uses one to [`Authority::compact`]
//! its journal into a new segment that continues the chain from the snapshot
//! head while the previous file is archived, never deleted; it dates that
//! snapshot by its own clock. It never signs a snapshot larger than
//! [`MAX_SNAPSHOT_BYTES`] or with more than [`MAX_ENTRIES`] entries, the
//! bounds every reader applies.

use std::collections::{BTreeMap, HashMap};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, parse_as};
use tatarus_crypto::{PublicKey, SigningKey};

use crate::local_file;
pub use crate::signed::{Head, Record, TailRepair, monotonic_ns};
use crate::signed::{
    Journal, MAX_SAFE_INTEGER, Segment, canonical, name_missing_checkpoint, repair_torn_tail,
    require_ed25519, sha256, validate_id, verify_signature,
};
pub use tatarus_revocation::{Freshness, HARD_STALE_AT, Operation, RevocationView};

const RECORD_DOMAIN: &str = "nexus-tatarusgate/revocation-entry/v1";
const HEARTBEAT_DOMAIN: &str = "nexus-tatarusgate/revocation-heartbeat/v1";
const ACK_DOMAIN: &str = "nexus-tatarusgate/revocation-ack/v1";
const SNAPSHOT_DOMAIN: &str = "nexus-tatarusgate/revocation-snapshot/v1";
/// Maximum revocation entries in force at once in one local list.
///
/// A record that has expired, or that a later record for the same selector
/// superseded, is not in force and does not count. The chain itself is bounded
/// per file by [`MAX_SEGMENT_RECORDS`]; [`Authority::compact`] starts a new file.
pub const MAX_ENTRIES: usize = 10_000;
/// Maximum signed records one journal file (chain segment) may hold.
///
/// Five times [`MAX_ENTRIES`], so that expired and superseded records leave
/// room before the operator compacts. [`InForce::segment_records`] shows how
/// full the current segment is.
pub const MAX_SEGMENT_RECORDS: usize = 5 * MAX_ENTRIES;
/// Default journal slots reserved exclusively for manual operator kills (V22).
pub const DEFAULT_OPERATOR_RESERVE: usize = 2_000;
/// Default per-tenant cap on automated revocation entries (V22).
pub const DEFAULT_PER_TENANT_AUTOMATED_CAP: usize = 1_000;
const MAX_CLOCK_SKEW_MS: u64 = 500;

/// The longest life of any delegation tree, in milliseconds: eight hours.
///
/// This is `tatarus_core::limits::delegation::TREE_MAX_TTL`, which this crate
/// cannot import; `tatarus-revocation-api` asserts their equality at compile
/// time. Every token ends with its tree, so a kill that names trees begun at
/// or before a time has nothing left to block this long after it.
pub const TREE_CEILING_MS: u64 = 8 * 60 * 60 * 1_000;
/// Safety margin added to every derived expiry: five minutes.
///
/// It covers the 60 s token lifetime a tree's end does not already bound, the
/// 500 ms heartbeat clock agreement, and a Token Service clock running ahead
/// of the authority by a few minutes when it computed a tree's end.
pub const EXPIRY_SAFETY_MARGIN_MS: u64 = 5 * 60 * 1_000;
/// How long a session cutoff stays in force after its cutoff time.
pub const SESSION_KILL_LIFETIME_MS: u64 = TREE_CEILING_MS + EXPIRY_SAFETY_MARGIN_MS;

/// Maximum number of signed records returned by one pull.
pub const PULL_PAGE_ENTRIES: usize = 64;
/// An upper bound on one canonical signed kill record, in bytes.
///
/// The largest record names a cluster, tenant, value, owner and reason code
/// of 256 bytes each (the identifier limit), is an automated
/// [`Kind::Transaction`] kill with an explicit bound, and has a sequence and
/// a bound of sixteen digits: 1,840 bytes. `tests/snapshot_bounds.rs` builds
/// it and pins it below this bound, which leaves about 11% of margin.
pub const MAX_KILL_RECORD_BYTES: usize = 2_048;
/// An upper bound on a canonical snapshot apart from its records: the
/// domain, a 256-byte cluster, the head, the time, the key identifier and
/// the signature (about 500 bytes; pinned by the same test).
pub const SNAPSHOT_ENVELOPE_BYTES: usize = 1_024;
/// Largest canonical snapshot: [`MAX_ENTRIES`] records of
/// [`MAX_KILL_RECORD_BYTES`], the commas between them, and the envelope.
///
/// About 19.5 MiB. [`Authority::sign_snapshot`] refuses to produce a larger
/// one, so that a replica and [`read_snapshot_file`] never meet a snapshot
/// the authority signed and they cannot read.
pub const MAX_SNAPSHOT_BYTES: usize =
    MAX_ENTRIES * (MAX_KILL_RECORD_BYTES + 1) + SNAPSHOT_ENVELOPE_BYTES;
/// An upper bound on the parser nodes of one record (33 for the largest;
/// pinned by `tests/snapshot_bounds.rs`).
const SNAPSHOT_RECORD_NODES: usize = 48;
/// An upper bound on the parser nodes of a snapshot apart from its records
/// (21; pinned by the same test).
const SNAPSHOT_ENVELOPE_NODES: usize = 64;
/// Parser bounds for a snapshot of [`MAX_ENTRIES`] records of the largest
/// size. Records nest seven containers deep in a snapshot.
pub const SNAPSHOT_LIMITS: Limits = Limits::new(
    MAX_SNAPSHOT_BYTES,
    16,
    MAX_ENTRIES * SNAPSHOT_RECORD_NODES + SNAPSHOT_ENVELOPE_NODES,
);
/// How often [`Authority::current_snapshot`] re-signs the effective set by default.
pub const DEFAULT_SNAPSHOT_CADENCE: Duration = Duration::from_secs(60);

/// Admission capacity policy separating manual operator kills from automated tenant bursts (V22).
///
/// Every bound counts entries in force (see [`MAX_ENTRIES`]); expired and
/// superseded records free their slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCapacity {
    /// Maximum entries in force at once (`1..=MAX_ENTRIES`).
    pub max_entries: usize,
    /// Entries reserved exclusively for [`KillOrigin::Operator`] kills (`<= max_entries`).
    pub operator_reserve: usize,
    /// Maximum [`KillOrigin::Automated`] entries any single tenant may occupy.
    pub per_tenant_automated_cap: usize,
}

impl AuthorityCapacity {
    /// Production default capacity: 10,000 total, 2,000 operator-reserved, 1,000 per-tenant automated cap.
    pub const DEFAULT: Self = Self {
        max_entries: MAX_ENTRIES,
        operator_reserve: DEFAULT_OPERATOR_RESERVE,
        per_tenant_automated_cap: DEFAULT_PER_TENANT_AUTOMATED_CAP,
    };

    /// Validate and build a custom capacity policy.
    pub fn new(
        max_entries: usize,
        operator_reserve: usize,
        per_tenant_automated_cap: usize,
    ) -> Result<Self> {
        ensure!(
            (1..=MAX_ENTRIES).contains(&max_entries),
            "max_entries must be within 1..={MAX_ENTRIES}"
        );
        ensure!(
            operator_reserve <= max_entries,
            "operator_reserve cannot exceed max_entries"
        );
        let automated_pool = max_entries.saturating_sub(operator_reserve);
        ensure!(
            per_tenant_automated_cap <= automated_pool,
            "per_tenant_automated_cap cannot exceed automated pool capacity"
        );
        Ok(Self {
            max_entries,
            operator_reserve,
            per_tenant_automated_cap,
        })
    }

    /// Maximum combined entries available to [`KillOrigin::Automated`] writes across all tenants.
    #[must_use]
    pub const fn automated_pool_limit(self) -> usize {
        self.max_entries.saturating_sub(self.operator_reserve)
    }
}

impl Default for AuthorityCapacity {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Resume a pull from a verified journal head and bind its freshness proof
/// to a challenge generated for this request.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    /// The replica's last verified journal head.
    pub head: Head,
    /// An unpredictable challenge generated by the replica.
    pub challenge: PullChallenge,
}

/// A bounded page of signed records and its continuation or freshness proof.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PullPage {
    /// Contiguous records in journal order after the requested head.
    pub entries: Vec<Record<Kill>>,
    /// Whether the replica has reached the signed head.
    pub end: PullEnd,
}

/// The boundary of a pull page.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum PullEnd {
    /// Pull again from the last record of this page.
    More,
    /// A freshness statement for the final head and this pull's challenge.
    Heartbeat(Heartbeat),
}

/// One signed journal record or freshness statement on a subscription.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum StreamEvent {
    /// The next contiguous journal record.
    Entry(Record<Kill>),
    /// A freshness statement for the verified end of the journal.
    Heartbeat(Heartbeat),
}

/// A request for the authority's current signed snapshot of the effective set.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRequest {}

/// Namespace of an identifier within a tenant's revocation list.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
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
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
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

/// Write origin class governing journal admission quotas (V22).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KillOrigin {
    /// Manual operator kill drawing from the full journal including the reserved operator pool.
    #[default]
    Operator,
    /// Automated IdP or tenant-triggered revocation subject to shared-pool and per-tenant caps.
    Automated,
}

impl KillOrigin {
    const fn is_operator(&self) -> bool {
        matches!(self, Self::Operator)
    }
}

/// Revocation statement committed by the local authority.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kill {
    /// Identity covered by the revocation.
    pub selector: Selector,
    /// Operator or issuer identifier recorded with the statement.
    pub owner: String,
    /// Stable operator- or issuer-supplied reason.
    pub reason_code: String,
    /// Write origin class governing journal admission quotas (V22).
    /// Omitted on the wire when [`KillOrigin::Operator`] to preserve canonical compatibility.
    #[serde(default, skip_serializing_if = "KillOrigin::is_operator")]
    pub origin: KillOrigin,
    /// Optional session-ending cutoff timestamp in Unix milliseconds (V23).
    ///
    /// - `None`: persistent revocation (account deactivation or manual operator kill;
    ///   blocks all calls regardless of tree start time until explicitly lifted).
    /// - `Some(cutoff_unix_ms)`: session-ending IdP cutoff (`Kind::User` only); blocks
    ///   trees/tokens started at or before `cutoff_unix_ms` (or with unverified start time)
    ///   while allowing freshly authenticated sessions started strictly after `cutoff_unix_ms`.
    ///   It expires [`SESSION_KILL_LIFETIME_MS`] after the cutoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cutoff_unix_ms: Option<u64>,
    /// Optional explicit bound, in Unix milliseconds, after which this kill is
    /// no longer in force. Only a [`Kind::Transaction`] kill may carry one,
    /// because only a tree has an end the token system guarantees; see
    /// [`Kill::tree`]. Omitted on the wire when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_until_unix_ms: Option<u64>,
}

impl Kill {
    /// Construct a persistent manual operator kill.
    #[must_use]
    pub fn operator(
        selector: Selector,
        owner: impl Into<String>,
        reason_code: impl Into<String>,
    ) -> Self {
        Self {
            selector,
            owner: owner.into(),
            reason_code: reason_code.into(),
            origin: KillOrigin::Operator,
            session_cutoff_unix_ms: None,
            effective_until_unix_ms: None,
        }
    }

    /// Construct a persistent automated kill (e.g., IdP account deactivation).
    #[must_use]
    pub fn automated(
        selector: Selector,
        owner: impl Into<String>,
        reason_code: impl Into<String>,
    ) -> Self {
        Self {
            selector,
            owner: owner.into(),
            reason_code: reason_code.into(),
            origin: KillOrigin::Automated,
            session_cutoff_unix_ms: None,
            effective_until_unix_ms: None,
        }
    }

    /// Construct an automated session-cutoff revocation for a user (V23).
    #[must_use]
    pub fn session_cutoff(
        tenant: impl Into<String>,
        user: impl Into<String>,
        owner: impl Into<String>,
        reason_code: impl Into<String>,
        cutoff_unix_ms: u64,
    ) -> Self {
        Self {
            selector: Selector {
                tenant: tenant.into(),
                kind: Kind::User,
                value: user.into(),
            },
            owner: owner.into(),
            reason_code: reason_code.into(),
            origin: KillOrigin::Automated,
            session_cutoff_unix_ms: Some(cutoff_unix_ms),
            effective_until_unix_ms: None,
        }
    }

    /// Construct an automated kill of one delegation tree that stays in force
    /// until `tree_ends_unix_ms` plus [`EXPIRY_SAFETY_MARGIN_MS`].
    ///
    /// The submitter states the tree's end as the Token Service bound it (at
    /// most [`TREE_CEILING_MS`] after the tree began). An operator who wants a
    /// transaction blocked for good uses [`Kill::operator`] instead.
    #[must_use]
    pub fn tree(
        tenant: impl Into<String>,
        transaction: impl Into<String>,
        owner: impl Into<String>,
        reason_code: impl Into<String>,
        tree_ends_unix_ms: u64,
    ) -> Self {
        Self {
            selector: Selector {
                tenant: tenant.into(),
                kind: Kind::Transaction,
                value: transaction.into(),
            },
            owner: owner.into(),
            reason_code: reason_code.into(),
            origin: KillOrigin::Automated,
            session_cutoff_unix_ms: None,
            effective_until_unix_ms: Some(
                tree_ends_unix_ms
                    .saturating_add(EXPIRY_SAFETY_MARGIN_MS)
                    .min(MAX_SAFE_INTEGER),
            ),
        }
    }

    /// The Unix millisecond at which this kill leaves the effective set, or
    /// `None` for a persistent kill.
    ///
    /// The rule: a session cutoff `c` expires at `c + SESSION_KILL_LIFETIME_MS`
    /// (`c` plus eight hours plus five minutes); a tree kill expires at its
    /// explicit `effective_until_unix_ms`; every other kill never expires. The
    /// kill is in force while the authority's clock reads strictly less than
    /// the bound.
    #[must_use]
    pub fn effective_until_unix_ms(&self) -> Option<u64> {
        match (self.session_cutoff_unix_ms, self.effective_until_unix_ms) {
            (Some(cutoff), _) => Some(cutoff.saturating_add(SESSION_KILL_LIFETIME_MS)),
            (None, bound) => bound,
        }
    }

    fn validate(&self) -> Result<()> {
        self.selector.validate()?;
        validate_id(&self.owner)?;
        validate_id(&self.reason_code)?;
        if let Some(cutoff) = self.session_cutoff_unix_ms {
            ensure!(
                self.selector.kind == Kind::User,
                "session cutoff is only valid for user selectors"
            );
            ensure!(
                (1..=MAX_SAFE_INTEGER).contains(&cutoff),
                "invalid session cutoff timestamp"
            );
            ensure!(
                self.effective_until_unix_ms.is_none(),
                "a session cutoff derives its own bound"
            );
        }
        if let Some(until) = self.effective_until_unix_ms {
            ensure!(
                self.selector.kind == Kind::Transaction,
                "an explicit bound is only valid for transaction selectors"
            );
            ensure!(
                (1..=MAX_SAFE_INTEGER).contains(&until),
                "invalid effective-until timestamp"
            );
        }
        Ok(())
    }

    fn effective(&self) -> Effective {
        match (self.session_cutoff_unix_ms, self.effective_until_unix_ms) {
            (Some(cutoff), _) => Effective::SessionCutoff {
                cutoff,
                until: cutoff.saturating_add(SESSION_KILL_LIFETIME_MS),
            },
            (None, Some(until)) => Effective::Bounded { until },
            (None, None) => Effective::Persistent,
        }
    }
}

/// [`Authority::kill`] refused a bounded kill whose bound the authority's
/// clock had already passed: it would revoke nothing.
///
/// An earlier record that covers the request is returned instead, as for any
/// retry; this error means there is none in force. The kill is not written,
/// so that a retry or a redelivery after the record expired, or after
/// compaction dropped it, does not grow the chain. Downcast an
/// [`anyhow::Error`] from [`Authority::kill`] or [`Authority::commit`] to
/// tell it apart from a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error(
    "kill already expired: its bound {until_unix_ms} is not after the authority's clock {now_unix_ms}"
)]
pub struct KillAlreadyExpired {
    /// The kill's bound ([`Kill::effective_until_unix_ms`]).
    pub until_unix_ms: u64,
    /// The authority's clock when it refused the kill.
    pub now_unix_ms: u64,
}

fn record_covers_request(committed: &Kill, requested: &Kill) -> bool {
    committed.selector == requested.selector && committed.effective().covers(requested.effective())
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
                && record_covers_request(&self.record.body.payload, &request.kill),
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

/// What the latest record for a selector says, independent of the clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effective {
    /// Every tree, for good.
    Persistent,
    /// Every tree, until the bound.
    Bounded { until: u64 },
    /// Trees begun at or before the cutoff, until the bound.
    SessionCutoff { cutoff: u64, until: u64 },
}

impl Effective {
    /// Whether this statement is still in force when the authority's clock
    /// reads `now`. With no clock reading nothing expires.
    fn in_force(self, now: Option<u64>) -> bool {
        match (self, now) {
            (Self::Persistent, _) | (_, None) => true,
            (Self::Bounded { until } | Self::SessionCutoff { until, .. }, Some(now)) => now < until,
        }
    }

    /// Whether a request for `incoming` adds nothing to this statement.
    fn covers(self, incoming: Self) -> bool {
        match (self, incoming) {
            (Self::Persistent, _) => true,
            (Self::Bounded { until }, Self::Bounded { until: requested }) => requested <= until,
            (
                Self::SessionCutoff { cutoff, .. },
                Self::SessionCutoff {
                    cutoff: requested, ..
                },
            ) => requested <= cutoff,
            _ => false,
        }
    }

    fn matches(self, tree_started_unix_ms: Option<u64>, now: Option<u64>) -> bool {
        self.in_force(now)
            && match self {
                Self::Persistent | Self::Bounded { .. } => true,
                // V23: fail closed if tree start time is absent, zero, or at/before cutoff.
                Self::SessionCutoff { cutoff, .. } => {
                    tree_started_unix_ms.is_none_or(|start| start == 0 || start <= cutoff)
                }
            }
    }
}

/// Where the latest record for a selector lives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordRef {
    /// In the snapshot this segment continues from.
    Anchored(usize),
    /// In the current segment.
    Segment(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SelectorState {
    effective: Effective,
    origin: KillOrigin,
    record: RecordRef,
}

/// Entries in force, counted by class, as an operator sees them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InForce {
    /// The clock reading the counts were taken at.
    pub as_of_unix_ms: u64,
    /// All entries in force.
    pub total: usize,
    /// Entries in force whose latest record is an operator kill.
    pub operator: usize,
    /// Entries in force whose latest record is an automated kill.
    pub automated: usize,
    /// Entries in force that never expire.
    pub persistent: usize,
    /// Entries in force with a bound: session cutoffs and tree kills.
    pub expiring: usize,
    /// Automated entries in force per tenant.
    pub automated_by_tenant: BTreeMap<String, usize>,
    /// Signed records in the current journal file, in force or not.
    pub segment_records: u64,
    /// The most records the current journal file may hold.
    pub segment_capacity: u64,
}

impl InForce {
    fn count(&mut self, selector: &Selector, state: &SelectorState) {
        self.total = self.total.saturating_add(1);
        match state.origin {
            KillOrigin::Operator => self.operator = self.operator.saturating_add(1),
            KillOrigin::Automated => {
                self.automated = self.automated.saturating_add(1);
                let tenant = self
                    .automated_by_tenant
                    .entry(selector.tenant.clone())
                    .or_insert(0);
                *tenant = tenant.saturating_add(1);
            }
        }
        match state.effective {
            Effective::Persistent => self.persistent = self.persistent.saturating_add(1),
            Effective::Bounded { .. } | Effective::SessionCutoff { .. } => {
                self.expiring = self.expiring.saturating_add(1);
            }
        }
    }
}

/// Signed statement of the effective set at a chain head.
///
/// The body names the chain (domain and cluster), the head (sequence and
/// hash), the time it was taken, the identifier of the entry key that signed
/// it (the SHA-256 of the raw public key) and the latest signed record of
/// every selector in force at that time, sorted by selector. Each record
/// verifies on its own under the entry key; the signature over the whole body
/// proves that none was left out. A snapshot says nothing about freshness:
/// that remains the freshness key's heartbeat at the snapshot head.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    body: SnapshotBody,
    signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotBody {
    domain: String,
    cluster: String,
    head: Head,
    issued_unix_ms: u64,
    key_id: String,
    entries: Vec<Record<Kill>>,
}

fn key_id(key: &PublicKey) -> String {
    sha256(key.as_bytes())
}

impl Snapshot {
    /// The chain head this snapshot describes.
    #[must_use]
    pub fn head(&self) -> &Head {
        &self.body.head
    }

    /// When the authority took it, in Unix milliseconds of its clock.
    #[must_use]
    pub fn issued_unix_ms(&self) -> u64 {
        self.body.issued_unix_ms
    }

    /// The latest record of every selector in force when it was taken.
    #[must_use]
    pub fn entries(&self) -> &[Record<Kill>] {
        &self.body.entries
    }

    /// Verify this snapshot standalone against the pinned entry key.
    ///
    /// Checks the domain, cluster and key identifier, the signature over the
    /// canonical body, that the head is well formed and the entries are
    /// sorted by selector without repeats, that none is numbered past the
    /// head, that there are at most [`MAX_ENTRIES`], and that every record
    /// verifies under the entry key.
    pub fn verify(&self, cluster: &str, entry_key: &PublicKey) -> Result<()> {
        let body = &self.body;
        ensure!(
            body.domain == SNAPSHOT_DOMAIN && body.cluster == cluster,
            "wrong snapshot scope"
        );
        ensure!(
            body.key_id == key_id(entry_key),
            "snapshot names another key"
        );
        ensure!(body.head.is_well_formed(), "invalid snapshot head");
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&body.issued_unix_ms),
            "invalid snapshot time"
        );
        ensure!(body.entries.len() <= MAX_ENTRIES, "oversized snapshot");
        verify_signature(entry_key, &canonical(body)?, &self.signature)?;
        let mut previous: Option<&Selector> = None;
        for record in &body.entries {
            let payload = &record.body.payload;
            payload.validate()?;
            ensure!(
                previous.is_none_or(|last| last < &payload.selector),
                "snapshot entries are not sorted by selector"
            );
            ensure!(
                record.body.sequence <= body.head.sequence,
                "snapshot entry is numbered past the head"
            );
            record.verify_signed(RECORD_DOMAIN, cluster, entry_key)?;
            previous = Some(&payload.selector);
        }
        Ok(())
    }
}

/// Single writer that replays, persists and signs the local revocation list.
pub struct Authority {
    cluster: String,
    path: PathBuf,
    journal: Journal<Kill>,
    freshness_key: SigningKey,
    capacity: AuthorityCapacity,
    /// The head the current segment continues from.
    base: Head,
    /// The records the segment's anchor snapshot carried.
    anchored: Vec<Record<Kill>>,
    /// The records in the current segment, in order.
    entries: Vec<Record<Kill>>,
    revoked: HashMap<Selector, SelectorState>,
    snapshot_cadence: Duration,
    cached_snapshot: Option<CachedSnapshot>,
}

/// Result of a verified repair of the local revocation journal.
#[derive(Debug, Serialize)]
pub struct RepairReport {
    /// Tip of the complete signed history after repair.
    pub head: Head,
    /// Number of bytes removed from the incomplete final line.
    pub removed_bytes: u64,
    /// The sequence of a complete final record that lacked its newline (or
    /// had one damaged byte in its place) and was kept, its newline
    /// restored. Absent when there was none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_sequence: Option<u64>,
}

/// What [`Authority::compact`] did.
#[derive(Debug, Serialize)]
pub struct CompactionReport {
    /// The head the new segment continues from.
    pub anchor: Head,
    /// Where the previous journal file now is.
    pub archived_journal: PathBuf,
    /// Where the previous segment's anchor now is, if it had one.
    pub archived_anchor: Option<PathBuf>,
    /// Records in force that the new anchor carries.
    pub retained: usize,
    /// Records of the previous segment and its anchor that are not carried
    /// forward: expired or superseded.
    pub dropped: usize,
}

/// The statement in force for a selector after a record for it is replayed.
///
/// A kill only ever widens what is revoked, so replay takes the wider of the
/// two statements, whatever order the records come in: persistent over
/// anything, the later bound of two tree kills, the later cutoff of two
/// session cutoffs. The authority never writes a record that adds nothing
/// to what it holds (see [`Effective::covers`]), but after compaction it no
/// longer holds an expired statement that a replica that followed the chain
/// still does; a later, narrower record for that selector must not stop the
/// replica. A tree kill and a session cutoff never name the same selector
/// (one is only valid for [`Kind::Transaction`], the other for
/// [`Kind::User`]), so the one transition left is refused.
fn next_effective_kill(existing: Option<Effective>, payload: &Kill) -> Result<Effective> {
    payload.validate()?;
    let incoming = payload.effective();
    match (existing, incoming) {
        (None, next) => Ok(next),
        (Some(Effective::Persistent), _) | (Some(_), Effective::Persistent) => {
            Ok(Effective::Persistent)
        }
        (Some(Effective::Bounded { until: prev }), Effective::Bounded { until: next }) => {
            Ok(Effective::Bounded {
                until: prev.max(next),
            })
        }
        (
            Some(previous @ Effective::SessionCutoff { cutoff: prev, .. }),
            Effective::SessionCutoff { cutoff: next, .. },
        ) => Ok(if next > prev { incoming } else { previous }),
        (Some(Effective::Bounded { .. }), Effective::SessionCutoff { .. })
        | (Some(Effective::SessionCutoff { .. }), Effective::Bounded { .. }) => {
            bail!("kill changes the bound kind of a selector in journal")
        }
    }
}

fn verify_kill_transition(
    record: &Record<Kill>,
    revoked: &mut HashMap<Selector, Effective>,
) -> Result<()> {
    let existing = revoked.get(&record.body.payload.selector).copied();
    let next = next_effective_kill(existing, &record.body.payload)?;
    revoked.insert(record.body.payload.selector.clone(), next);
    Ok(())
}

/// Whether `head` lies on the history that starts at `base` and continues
/// with the hashes in `history`, in order.
fn history_contains(base: &Head, history: impl Fn(usize) -> Option<String>, head: &Head) -> bool {
    if head.sequence < base.sequence {
        return false;
    }
    if head.sequence == base.sequence {
        return head == base;
    }
    head.sequence
        .checked_sub(base.sequence)
        .and_then(|offset| offset.checked_sub(1))
        .and_then(|index| usize::try_from(index).ok())
        .and_then(history)
        .is_some_and(|hash| head.hash.as_ref() == Some(&hash))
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

fn sibling(path: &Path, suffix: &str) -> Result<PathBuf> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("journal path has no file name")?;
    Ok(path.with_file_name(format!("{name}{suffix}")))
}

/// The sidecar that holds the signed snapshot a compacted segment continues from.
pub fn anchor_path(journal: &Path) -> Result<PathBuf> {
    sibling(journal, ".anchor")
}

fn read_anchor(journal: &Path, cluster: &str, entry_key: &PublicKey) -> Result<Option<Snapshot>> {
    let path = anchor_path(journal)?;
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect the journal anchor"),
    }
    let snapshot = read_snapshot_file(&path)?;
    snapshot
        .verify(cluster, entry_key)
        .context("journal anchor does not verify")?;
    Ok(Some(snapshot))
}

/// Read and parse, but do not verify, a snapshot an operator retained.
pub fn read_snapshot_file(path: &Path) -> Result<Snapshot> {
    let file = local_file::open_trusted_read(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_SNAPSHOT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_SNAPSHOT_BYTES, "oversized snapshot file");
    Ok(parse_as(&bytes, &SNAPSHOT_LIMITS)?)
}

fn write_new_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    local_file::sync_parent(path)
}

/// Rename without replacing: an archive is never overwritten.
fn rename_new(from: &Path, to: &Path) -> Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        from,
        rustix::fs::CWD,
        to,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("rename {} to {}", from.display(), to.display()))?;
    local_file::sync_parent(to)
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

    /// Verify the complete journal and repair only an unterminated final
    /// line: a complete record there is kept and its newline restored,
    /// anything else is removed (see [`TailRepair`]).
    ///
    /// The caller supplies the independently retained checkpoint, including a
    /// recorded empty head when recovering the first append. For a compacted
    /// segment the anchor sidecar is read and verified first, and the
    /// anchor head stands in for the empty head. The existing file stays
    /// exclusively locked until the repair is durable.
    pub fn repair_torn_tail(
        path: &Path,
        cluster: &str,
        key: &PublicKey,
        checkpoint: &Head,
    ) -> Result<RepairReport> {
        let anchor = read_anchor(path, cluster, key)?;
        let mut revoked: HashMap<Selector, Effective> = anchor
            .as_ref()
            .map(|snapshot| {
                snapshot
                    .entries()
                    .iter()
                    .map(|record| {
                        (
                            record.body.payload.selector.clone(),
                            record.body.payload.effective(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let start = anchor
            .as_ref()
            .map_or_else(Head::default, |snapshot| snapshot.head().clone());
        let segment = Segment {
            domain: RECORD_DOMAIN,
            stream: cluster,
            start: &start,
            limit: MAX_SEGMENT_RECORDS,
        };
        let (head, repair) = repair_torn_tail(path, &segment, key, checkpoint, |record| {
            verify_kill_transition(&record, &mut revoked)
        })?;
        let (removed_bytes, restored_sequence) = match repair {
            None => (0, None),
            Some(TailRepair::Removed { bytes }) => (bytes, None),
            Some(TailRepair::Restored { sequence, .. }) => (0, Some(sequence)),
        };
        Ok(RepairReport {
            head,
            removed_bytes,
            restored_sequence,
        })
    }

    /// Open an initialized journal using distinct entry and freshness keys and default V22 capacity.
    pub fn open(
        path: &Path,
        cluster: &str,
        entry_key: SigningKey,
        freshness_key: SigningKey,
    ) -> Result<Self> {
        Self::open_with_checkpoint_and_capacity(
            path,
            cluster,
            entry_key,
            freshness_key,
            None,
            AuthorityCapacity::DEFAULT,
        )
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
        Self::open_with_checkpoint_and_capacity(
            path,
            cluster,
            entry_key,
            freshness_key,
            checkpoint,
            AuthorityCapacity::DEFAULT,
        )
    }

    /// Open an initialized journal with explicit V22 admission capacity bounds.
    ///
    /// When the anchor sidecar ([`anchor_path`]) exists, the file is a
    /// compacted segment: the anchor is verified under the entry key, its
    /// records form the initial state, and the first record in the file must
    /// continue the anchor head. A checkpoint must then lie at or after the
    /// anchor; one from before compaction is only verifiable against the
    /// archived file.
    pub fn open_with_checkpoint_and_capacity(
        path: &Path,
        cluster: &str,
        entry_key: SigningKey,
        freshness_key: SigningKey,
        checkpoint: Option<&Head>,
        capacity: AuthorityCapacity,
    ) -> Result<Self> {
        let capacity = AuthorityCapacity::new(
            capacity.max_entries,
            capacity.operator_reserve,
            capacity.per_tenant_automated_cap,
        )?;
        let entry_public = entry_key.public_key();
        require_distinct_keys(&entry_public, &freshness_key.public_key())?;
        if let Some(checkpoint) = checkpoint {
            ensure!(checkpoint.is_cursor(), "invalid revocation checkpoint");
        }
        let anchor = read_anchor(path, cluster, &entry_public)?;
        let (base, anchored) = match anchor {
            Some(snapshot) => (snapshot.body.head, snapshot.body.entries),
            None => (Head::default(), Vec::new()),
        };
        let mut revoked: HashMap<Selector, SelectorState> = HashMap::new();
        for (index, record) in anchored.iter().enumerate() {
            let payload = &record.body.payload;
            ensure!(
                revoked
                    .insert(
                        payload.selector.clone(),
                        SelectorState {
                            effective: payload.effective(),
                            origin: payload.origin,
                            record: RecordRef::Anchored(index),
                        },
                    )
                    .is_none(),
                "journal anchor repeats a selector"
            );
        }
        let mut entries = Vec::new();
        let segment = Segment {
            domain: RECORD_DOMAIN,
            stream: cluster,
            start: &base,
            limit: MAX_SEGMENT_RECORDS,
        };
        // The journal looks for the checkpoint (the anchor head or a record
        // after it) before it repairs anything after the last newline.
        let journal = Journal::open(
            path,
            &segment,
            entry_key,
            false,
            checkpoint,
            |record: Record<Kill>| {
                let payload = &record.body.payload;
                let existing = revoked.get(&payload.selector).copied();
                let next = next_effective_kill(existing.map(|state| state.effective), payload)?;
                // A record that widens nothing leaves the record in force as it is.
                if existing.is_none_or(|state| state.effective != next) {
                    revoked.insert(
                        payload.selector.clone(),
                        SelectorState {
                            effective: next,
                            origin: payload.origin,
                            record: RecordRef::Segment(entries.len()),
                        },
                    );
                }
                entries.push(record);
                Ok(())
            },
        )
        .map_err(|error| {
            name_missing_checkpoint(
                error,
                "journal does not include the retained revocation checkpoint",
            )
        })?;
        Ok(Self {
            cluster: cluster.into(),
            path: path.to_path_buf(),
            journal,
            freshness_key,
            capacity,
            base,
            anchored,
            entries,
            revoked,
            snapshot_cadence: DEFAULT_SNAPSHOT_CADENCE,
            cached_snapshot: None,
        })
    }

    /// Return the configured V22 capacity policy for this authority.
    #[must_use]
    pub const fn capacity(&self) -> AuthorityCapacity {
        self.capacity
    }

    /// The head the current journal segment continues from: the empty head
    /// for a journal that was never compacted.
    #[must_use]
    pub fn base(&self) -> &Head {
        &self.base
    }

    /// The journal head.
    #[must_use]
    pub fn head(&self) -> &Head {
        self.journal.head()
    }

    /// What opening the journal did about bytes after its last newline, if
    /// anything; a caller that opens the authority reports it to the
    /// operator. A [`TailRepair::Restored`] record was kept whole; a
    /// [`TailRepair::Removed`] line was not a complete record.
    #[must_use]
    pub fn tail_repair(&self) -> Option<TailRepair> {
        self.journal.tail_repair()
    }

    /// Count the entries in force by class when the authority's clock reads `now_unix_ms`.
    #[must_use]
    pub fn in_force(&self, now_unix_ms: u64) -> InForce {
        let mut counts = InForce {
            as_of_unix_ms: now_unix_ms,
            total: 0,
            operator: 0,
            automated: 0,
            persistent: 0,
            expiring: 0,
            automated_by_tenant: BTreeMap::new(),
            segment_records: self.journal.records_in_file(),
            segment_capacity: MAX_SEGMENT_RECORDS as u64,
        };
        for (selector, state) in &self.revoked {
            if state.effective.in_force(Some(now_unix_ms)) {
                counts.count(selector, state);
            }
        }
        counts
    }

    /// Return remaining slots available to [`KillOrigin::Operator`] kills at `now_unix_ms`.
    #[must_use]
    pub fn remaining_operator_slots(&self, now_unix_ms: u64) -> usize {
        self.capacity
            .max_entries
            .saturating_sub(self.in_force(now_unix_ms).total)
    }

    /// Return remaining automated slots available to `tenant` at `now_unix_ms`
    /// under V22 pool and per-tenant caps.
    #[must_use]
    pub fn remaining_automated_slots_for_tenant(&self, tenant: &str, now_unix_ms: u64) -> usize {
        let counts = self.in_force(now_unix_ms);
        let total_remaining = self.capacity.max_entries.saturating_sub(counts.total);
        let pool_remaining = self
            .capacity
            .automated_pool_limit()
            .saturating_sub(counts.automated);
        let tenant_used = counts.automated_by_tenant.get(tenant).copied().unwrap_or(0);
        let tenant_remaining = self
            .capacity
            .per_tenant_automated_cap
            .saturating_sub(tenant_used);
        total_remaining.min(pool_remaining).min(tenant_remaining)
    }

    fn check_admission(&self, kill: &Kill, now_unix_ms: u64) -> Result<()> {
        let counts = self.in_force(now_unix_ms);
        ensure!(
            counts.total < self.capacity.max_entries,
            "revocation journal capacity exhausted"
        );
        match kill.origin {
            KillOrigin::Operator => Ok(()),
            KillOrigin::Automated => {
                ensure!(
                    counts.automated < self.capacity.automated_pool_limit(),
                    "automated revocation pool exhausted; remaining capacity reserved for operator kills"
                );
                let tenant_used = counts
                    .automated_by_tenant
                    .get(&kill.selector.tenant)
                    .copied()
                    .unwrap_or(0);
                ensure!(
                    tenant_used < self.capacity.per_tenant_automated_cap,
                    "per-tenant automated revocation capacity exhausted"
                );
                Ok(())
            }
        }
    }

    fn record_at(&self, record: RecordRef) -> Result<Record<Kill>> {
        match record {
            RecordRef::Anchored(index) => self.anchored.get(index),
            RecordRef::Segment(index) => self.entries.get(index),
        }
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("revocation index mismatch"))
    }

    /// Commit a revocation statement, enforcing V22 quotas and V23 monotonic cutoff rules.
    ///
    /// Returns the existing commit idempotently when the selector is already persistently
    /// revoked or already covered by an equal or newer bound. Refuses, with
    /// [`KillAlreadyExpired`], a bounded kill that nothing covers and whose bound the
    /// authority's clock has already passed.
    pub fn kill(&mut self, kill: Kill) -> Result<Record<Kill>> {
        self.commit_entry(kill, false).map(|(record, _)| record)
    }

    fn commit_entry(&mut self, kill: Kill, measure: bool) -> Result<(Record<Kill>, Option<u64>)> {
        kill.validate()?;
        self.journal.require_healthy()?;
        let existing = self.revoked.get(&kill.selector).copied();
        if let Some(state) = existing
            && state.effective.covers(kill.effective())
        {
            return Ok((self.record_at(state.record)?, None));
        }
        let now = unix_ms()?;
        if let Some(until_unix_ms) = kill.effective_until_unix_ms()
            && until_unix_ms <= now
        {
            return Err(KillAlreadyExpired {
                until_unix_ms,
                now_unix_ms: now,
            }
            .into());
        }
        self.check_admission(&kill, now)?;
        let next_effective = next_effective_kill(existing.map(|state| state.effective), &kill)?;
        let (record, committed_at) = self.journal.append_with_timing(kill, measure)?;
        self.revoked.insert(
            record.body.payload.selector.clone(),
            SelectorState {
                effective: next_effective,
                origin: record.body.payload.origin,
                record: RecordRef::Segment(self.entries.len()),
            },
        );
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

    /// A subscriber can resume only from the same verified journal history
    /// that this segment holds: from its anchor or any record after it.
    pub fn can_resume(&self, head: &Head) -> bool {
        history_contains(
            &self.base,
            |index| self.entries.get(index).map(|entry| entry.hash.clone()),
            head,
        )
    }

    /// The cursor is the number of records already verified by the subscriber.
    pub fn entry_after(&self, cursor: u64) -> Result<Option<&Record<Kill>>> {
        let offset = cursor
            .checked_sub(self.base.sequence)
            .context("subscriber cursor precedes this journal segment")?;
        let offset = usize::try_from(offset)?;
        ensure!(
            offset <= self.entries.len(),
            "subscriber cursor is ahead of the journal"
        );
        Ok(self.entries.get(offset))
    }

    /// Copy the next subscription event and its heartbeat time. The caller
    /// validates the initial cursor with [`Self::can_resume`] before streaming.
    /// `None` means the subscriber is caught up and the clock has not advanced
    /// past its last heartbeat. A journal record preserves that prior time.
    pub fn stream_event_after(
        &self,
        cursor: u64,
        last_heartbeat_ms: u64,
    ) -> Result<Option<(StreamEvent, u64)>> {
        if let Some(record) = self.entry_after(cursor)? {
            return Ok(Some((
                StreamEvent::Entry(record.clone()),
                last_heartbeat_ms,
            )));
        }
        let now = unix_ms()?;
        if now <= last_heartbeat_ms {
            return Ok(None);
        }
        Ok(Some((StreamEvent::Heartbeat(self.heartbeat(now)?), now)))
    }

    /// Copy the next bounded page and, at the end of the journal, sign its
    /// durable head in the same read of authority state.
    ///
    /// Returns None for a cursor outside this journal history. A continuation
    /// carries records only. The replica must verify those records and a
    /// challenge-bound heartbeat before treating the new head as fresh.
    pub fn pull_page(&self, request: &PullRequest) -> Result<Option<PullPage>> {
        if !self.can_resume(&request.head) {
            return Ok(None);
        }
        let offset = usize::try_from(request.head.sequence.saturating_sub(self.base.sequence))?;
        let remaining = self
            .entries
            .get(offset..)
            .ok_or_else(|| anyhow::anyhow!("subscriber cursor is ahead of the journal"))?;
        let entries = remaining.iter().take(PULL_PAGE_ENTRIES).cloned().collect();
        let end = if remaining.len() > PULL_PAGE_ENTRIES {
            PullEnd::More
        } else {
            PullEnd::Heartbeat(self.pull_heartbeat(unix_ms()?, request.challenge)?)
        };
        Ok(Some(PullPage { entries, end }))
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

    /// Sign a snapshot of the entries in force at `now_unix_ms` at the current head.
    ///
    /// Refuses to produce a snapshot that [`Snapshot::verify`] or
    /// [`read_snapshot_file`] would refuse: more than [`MAX_ENTRIES`] records
    /// in force at `now_unix_ms` (possible only for a time before the clock
    /// that admitted them) or a canonical encoding over
    /// [`MAX_SNAPSHOT_BYTES`].
    pub fn sign_snapshot(&self, now_unix_ms: u64) -> Result<Snapshot> {
        self.encode_snapshot(now_unix_ms)
            .map(|(snapshot, _)| snapshot)
    }

    /// [`Self::sign_snapshot`] and its canonical bytes.
    fn encode_snapshot(&self, now_unix_ms: u64) -> Result<(Snapshot, Vec<u8>)> {
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&now_unix_ms),
            "invalid clock"
        );
        let key = self.journal.signing_key()?;
        let mut entries = Vec::new();
        for state in self.revoked.values() {
            if state.effective.in_force(Some(now_unix_ms)) {
                entries.push(self.record_at(state.record)?);
            }
        }
        ensure!(
            entries.len() <= MAX_ENTRIES,
            "{} entries are in force at {now_unix_ms}, more than a snapshot holds ({MAX_ENTRIES})",
            entries.len()
        );
        entries.sort_by(|a, b| a.body.payload.selector.cmp(&b.body.payload.selector));
        let body = SnapshotBody {
            domain: SNAPSHOT_DOMAIN.into(),
            cluster: self.cluster.clone(),
            head: self.journal.head().clone(),
            issued_unix_ms: now_unix_ms,
            key_id: key_id(&key.public_key()),
            entries,
        };
        let signature = hex::encode(key.sign(&canonical(&body)?)?);
        let snapshot = Snapshot { body, signature };
        let encoded = canonical(&snapshot)?;
        ensure!(
            encoded.len() <= MAX_SNAPSHOT_BYTES,
            "a snapshot of {} bytes is larger than a replica reads ({MAX_SNAPSHOT_BYTES})",
            encoded.len()
        );
        Ok((snapshot, encoded))
    }

    /// How often [`Self::current_snapshot`] re-signs the effective set.
    #[must_use]
    pub const fn snapshot_cadence(&self) -> Duration {
        self.snapshot_cadence
    }

    /// Set how often [`Self::current_snapshot`] re-signs the effective set.
    pub fn set_snapshot_cadence(&mut self, cadence: Duration) -> Result<()> {
        ensure!(!cadence.is_zero(), "snapshot cadence must be positive");
        self.snapshot_cadence = cadence;
        Ok(())
    }

    /// The snapshot the authority serves to replicas that resume from one.
    ///
    /// It is re-signed when none is held, when the head has moved since, or
    /// when the held one is at least a cadence old or dated after
    /// `now_unix_ms`; otherwise the held one is returned, so a burst of
    /// resyncing replicas costs one signing per cadence. An older snapshot
    /// is still a true statement at its head; the replica streams forward
    /// from there.
    pub fn current_snapshot(&mut self, now_unix_ms: u64) -> Result<Snapshot> {
        self.refresh_snapshot(now_unix_ms)
            .map(|cached| cached.snapshot.clone())
    }

    /// The canonical bytes of [`Self::current_snapshot`], shared with the
    /// held snapshot rather than copied or encoded again for each reader.
    pub fn current_snapshot_bytes(&mut self, now_unix_ms: u64) -> Result<Arc<[u8]>> {
        self.refresh_snapshot(now_unix_ms)
            .map(|cached| Arc::clone(&cached.encoded))
    }

    fn refresh_snapshot(&mut self, now_unix_ms: u64) -> Result<&CachedSnapshot> {
        let cadence_ms = u64::try_from(self.snapshot_cadence.as_millis()).unwrap_or(u64::MAX);
        let reusable = self.cached_snapshot.as_ref().is_some_and(|cached| {
            let issued = cached.snapshot.issued_unix_ms();
            cached.snapshot.head() == self.journal.head()
                && issued <= now_unix_ms
                && now_unix_ms.saturating_sub(issued) < cadence_ms
        });
        if !reusable {
            let (snapshot, encoded) = self.encode_snapshot(now_unix_ms)?;
            self.cached_snapshot = Some(CachedSnapshot {
                snapshot,
                encoded: encoded.into(),
            });
        }
        self.cached_snapshot
            .as_ref()
            .context("snapshot was not retained")
    }

    /// Start a new journal segment anchored to a snapshot of the current head.
    ///
    /// The rule: the snapshot is signed at the current head `H` (sequence
    /// `N`) at the authority's own clock ([`unix_ms`]), never a caller's, and
    /// one a replica could not read is refused ([`Self::sign_snapshot`]).
    /// Every name a file moves to must be free (`<journal>.archived-N`, and
    /// `<journal>.anchor.archived-N` when the segment has an anchor, or no
    /// [`anchor_path`] when it has none); otherwise compaction is refused
    /// with nothing changed. The snapshot's canonical bytes are written to
    /// `<journal>.anchor.tmp` and an empty `<journal>.segment.tmp` is
    /// created, both synced, and then four renames follow, none of which
    /// replaces a file:
    ///
    /// 1. the previous anchor, if any, to `<journal>.anchor.archived-N`;
    /// 2. `<journal>.anchor.tmp` to [`anchor_path`];
    /// 3. the journal to `<journal>.archived-N`;
    /// 4. `<journal>.segment.tmp` to the journal.
    ///
    /// The writer then continues from `H` in the new file, so the next
    /// record is numbered `N + 1` with `previous_hash` equal to `H`'s hash.
    /// Nothing is deleted but a stale `<journal>.anchor.tmp` or an empty
    /// stale `<journal>.segment.tmp` from an earlier attempt, and no archive
    /// name is ever overwritten. A verifier of the archived file replays it
    /// from its own anchor (or from the empty head) and finds `H` at its
    /// end; a verifier of the new segment starts from the anchor snapshot,
    /// which verifies standalone.
    ///
    /// If anything fails from the first rename on, the writer refuses every
    /// later kill, heartbeat and snapshot until it is opened again, so that
    /// nothing is acknowledged that the recovery below could lose. A failure
    /// or a stop part-way leaves one of these layouts, each of which the
    /// next open refuses; the archived files are complete in every case:
    ///
    /// - After step 1 (only when the segment had an anchor): the journal and
    ///   no anchor. Move `<journal>.anchor.tmp` to the anchor and go on as
    ///   after step 2, or undo by moving `<journal>.anchor.archived-N` back
    ///   to the anchor.
    /// - After step 2: the whole previous segment next to the new anchor.
    ///   Move the journal to `<journal>.archived-N` and go on as after step 3.
    /// - After step 3: no journal. Move `<journal>.segment.tmp` to the
    ///   journal (or initialize an empty one).
    pub fn compact(&mut self) -> Result<CompactionReport> {
        self.journal.require_healthy()?;
        ensure!(
            !self.entries.is_empty(),
            "journal segment has no records to compact"
        );
        let (snapshot, encoded) = self.encode_snapshot(unix_ms()?)?;
        let anchor = snapshot.head().clone();
        let retained = snapshot.entries().len();
        let suffix = format!(".archived-{}", anchor.sequence);

        let anchor_file = anchor_path(&self.path)?;
        let archived_journal = sibling(&self.path, &suffix)?;
        let archived_anchor = if self.base.sequence > 0 {
            Some(sibling(&self.path, &format!(".anchor{suffix}"))?)
        } else {
            None
        };
        require_absent(&archived_journal)?;
        require_absent(archived_anchor.as_deref().unwrap_or(&anchor_file))?;
        let staged_anchor = sibling(&self.path, ".anchor.tmp")?;
        let staged_segment = sibling(&self.path, ".segment.tmp")?;
        remove_stale(&staged_anchor, false)?;
        remove_stale(&staged_segment, true)?;
        write_new_private(&staged_anchor, &encoded)?;
        write_new_private(&staged_segment, &[])?;

        let moved = self.move_to_new_segment(
            &staged_anchor,
            &staged_segment,
            &anchor_file,
            archived_anchor.as_deref(),
            &archived_journal,
            &anchor,
        );
        if let Err(error) = moved {
            // The files are between two layouts and the writer may still
            // hold the old one; it stops until an operator recovers them.
            self.journal.mark_failed();
            return Err(error.context(
                "compaction stopped part-way; the writer refuses until the journal files are recovered",
            ));
        }
        let dropped = self
            .anchored
            .len()
            .saturating_add(self.entries.len())
            .saturating_sub(retained);
        self.base = anchor.clone();
        self.anchored = snapshot.body.entries.clone();
        self.entries.clear();
        self.revoked = self
            .anchored
            .iter()
            .enumerate()
            .map(|(index, record)| {
                let payload = &record.body.payload;
                (
                    payload.selector.clone(),
                    SelectorState {
                        effective: payload.effective(),
                        origin: payload.origin,
                        record: RecordRef::Anchored(index),
                    },
                )
            })
            .collect();
        self.cached_snapshot = Some(CachedSnapshot {
            snapshot,
            encoded: encoded.into(),
        });
        Ok(CompactionReport {
            anchor,
            archived_journal,
            archived_anchor,
            retained,
            dropped,
        })
    }

    /// The four renames of [`Self::compact`] and the writer's move onto the
    /// new file. Any error leaves the layout part-way.
    fn move_to_new_segment(
        &mut self,
        staged_anchor: &Path,
        staged_segment: &Path,
        anchor_file: &Path,
        archived_anchor: Option<&Path>,
        archived_journal: &Path,
        anchor: &Head,
    ) -> Result<()> {
        if let Some(archived) = archived_anchor {
            rename_new(anchor_file, archived)?;
        }
        compaction_fault(1)?;
        rename_new(staged_anchor, anchor_file)?;
        compaction_fault(2)?;
        rename_new(&self.path, archived_journal)?;
        compaction_fault(3)?;
        rename_new(staged_segment, &self.path)?;
        compaction_fault(4)?;
        self.journal.restart(&self.path, anchor)
    }
}

/// The snapshot [`Authority::current_snapshot`] holds, with its canonical
/// bytes.
struct CachedSnapshot {
    snapshot: Snapshot,
    encoded: Arc<[u8]>,
}

/// Refuse to go on when `path` exists: compaction never replaces a file.
fn require_absent(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "{} already exists, and compaction never replaces a file",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

/// Remove what an earlier, interrupted compaction staged at `path`. A
/// staged segment is removed only while it is an empty regular file.
fn remove_stale(path: &Path, only_if_empty: bool) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                !only_if_empty || (metadata.is_file() && metadata.len() == 0),
                "{} is not an empty file; inspect it before compacting",
                path.display()
            );
            std::fs::remove_file(path)
                .with_context(|| format!("remove the stale {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

#[cfg(test)]
thread_local! {
    /// The step of [`Authority::move_to_new_segment`] after which a test makes
    /// compaction fail.
    static COMPACTION_FAULT: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn compaction_fault(step: u8) -> Result<()> {
    ensure!(
        COMPACTION_FAULT.with(std::cell::Cell::get) != Some(step),
        "injected failure after compaction step {step}"
    );
    Ok(())
}

#[cfg(not(test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the test build injects failures here"
)]
const fn compaction_fault(_step: u8) -> Result<()> {
    Ok(())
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
/// and an authenticated tree start time; tree liveness is derived here from the
/// accepted heartbeat, never from a caller-supplied claim.
///
/// # Staleness after a head mismatch
///
/// A heartbeat signed for a head other than the one this replica verified is
/// refused and changes nothing: the replica keeps its last verified copy and
/// its last accepted heartbeat, whose age the freshness ladder then grades.
/// Until the replica catches up (its transport resumes from its head), a kill
/// the authority committed after that heartbeat is not enforced here, and the
/// ladder bounds the exposure: high-impact calls and new delegations pass for
/// at most 5 s of heartbeat age, writes on live trees for 15 min, reads on
/// live trees until [`HARD_STALE_AT`] (8 h), after which the copy permits
/// nothing. Known kills are enforced in every state.
pub struct Replica {
    cluster: String,
    entry_key: PublicKey,
    freshness_key: PublicKey,
    /// The head this replica's history starts from: a snapshot head, or empty.
    base: Head,
    head: Head,
    /// Record hashes after `base`, in order.
    history: Vec<String>,
    revoked: HashMap<Selector, Effective>,
    last_signed_time: u64,
    accepted: Option<AcceptedHeartbeat>,
    pending_checkpoint: Option<Head>,
    /// An entry could not be applied; only a snapshot moves this replica on.
    resync: bool,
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
            ensure!(checkpoint.is_cursor(), "invalid revocation checkpoint");
        }
        require_distinct_keys(&entry_key, &freshness_key)?;
        Ok(Self {
            cluster: cluster.into(),
            entry_key,
            freshness_key,
            base: Head::default(),
            head: Head::default(),
            history: Vec::new(),
            revoked: HashMap::new(),
            last_signed_time: 0,
            accepted: None,
            pending_checkpoint: checkpoint,
            resync: false,
        })
    }

    /// Read the last cursor verified by this replica.
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// The head this replica's verified history starts from.
    pub fn base(&self) -> &Head {
        &self.base
    }

    /// Check whether another verified cursor belongs to this replica's history.
    /// A cursor from before this replica's base cannot be confirmed.
    pub fn contains_head(&self, head: &Head) -> bool {
        history_contains(&self.base, |index| self.history.get(index).cloned(), head)
    }

    /// Whether this replica should rebase onto a snapshot before it applies
    /// more records: it has replayed half of [`MAX_SEGMENT_RECORDS`] since
    /// its base, or [`Self::apply_entry`] refused an entry since its last
    /// snapshot. An authority that still accepts this replica's head would
    /// send the refused entry again on every resume, so a feeder that asks
    /// this before each pull or subscription moves on through the
    /// authority's snapshot instead of failing forever.
    #[must_use]
    pub fn needs_snapshot(&self) -> bool {
        self.resync || self.history.len() >= MAX_SEGMENT_RECORDS / 2
    }

    /// Invalidate freshness after a failed proof without discarding verified kills or replay state.
    ///
    /// During ordinary transport loss, let the last verified proof age instead.
    pub fn require_fresh_heartbeat(&mut self) {
        self.accepted = None;
    }

    /// Authenticate and apply the next contiguous kill record.
    ///
    /// A refused record changes nothing but the proof, which is dropped as
    /// for any record, and makes [`Self::needs_snapshot`] true until a
    /// snapshot is installed.
    pub fn apply_entry(&mut self, record: &Record<Kill>) -> Result<()> {
        self.accepted = None;
        let applied = self.try_apply_entry(record);
        if applied.is_err() {
            self.resync = true;
        }
        applied
    }

    fn try_apply_entry(&mut self, record: &Record<Kill>) -> Result<()> {
        ensure!(
            self.history.len() < MAX_SEGMENT_RECORDS,
            "replica record limit reached"
        );
        let selector = &record.body.payload.selector;
        let next_effective =
            next_effective_kill(self.revoked.get(selector).copied(), &record.body.payload)?;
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
        self.revoked.insert(selector.clone(), next_effective);
        Ok(())
    }

    /// Verify a snapshot and continue from its head.
    ///
    /// The snapshot must verify under the pinned entry key for this cluster
    /// and must not be behind this replica's head: an older snapshot cannot
    /// roll the replica back, and one at the same sequence must name the same
    /// hash. A snapshot ahead of the head replaces the replica's history and
    /// effective set with the authority's signed statement; call this only at
    /// start, when the authority has rejected this replica's resume head, or
    /// when [`Self::needs_snapshot`] asks for a rebase, because the snapshot
    /// carries no chain back to the replica's old head. A retained checkpoint
    /// from before the snapshot head cannot be confirmed through it and
    /// refuses the install; one at the head is confirmed, one after it stays
    /// pending. The heartbeat proof is dropped: freshness at the new head
    /// needs a heartbeat signed for it.
    ///
    /// A snapshot dated more than the 500 ms heartbeat clock agreement after
    /// this host's wall clock ([`unix_ms`]) is refused, as a heartbeat would
    /// be: an authority whose clock ran ahead has left out kills that are
    /// still in force. [`Self::install_snapshot_at`] takes the clock
    /// reading.
    pub fn install_snapshot(&mut self, snapshot: &Snapshot) -> Result<()> {
        self.install_snapshot_at(snapshot, unix_ms()?)
    }

    /// [`Self::install_snapshot`] with this host's wall clock reading
    /// `local_unix_ms`.
    pub fn install_snapshot_at(&mut self, snapshot: &Snapshot, local_unix_ms: u64) -> Result<()> {
        ensure!(
            snapshot.issued_unix_ms() <= local_unix_ms.saturating_add(MAX_CLOCK_SKEW_MS),
            "snapshot is dated ahead of this replica's clock"
        );
        snapshot.verify(&self.cluster, &self.entry_key)?;
        let head = snapshot.head();
        ensure!(
            head.sequence >= self.head.sequence,
            "snapshot is behind the verified head"
        );
        ensure!(
            head.sequence != self.head.sequence || head == &self.head,
            "snapshot head differs from the verified head at the same sequence"
        );
        if let Some(checkpoint) = &self.pending_checkpoint {
            ensure!(
                checkpoint.sequence >= head.sequence,
                "snapshot cannot confirm the retained revocation checkpoint"
            );
            if checkpoint.sequence == head.sequence {
                ensure!(
                    checkpoint == head,
                    "snapshot differs from the retained revocation checkpoint"
                );
            }
        }
        let mut revoked = HashMap::with_capacity(snapshot.entries().len());
        for record in snapshot.entries() {
            let payload = &record.body.payload;
            revoked.insert(payload.selector.clone(), payload.effective());
        }
        if self.pending_checkpoint.as_ref() == Some(head) {
            self.pending_checkpoint = None;
        }
        self.base = head.clone();
        self.head = head.clone();
        self.history.clear();
        self.revoked = revoked;
        self.accepted = None;
        self.resync = false;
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
        // Nothing is changed until the signature is verified: a heartbeat anyone can forge or
        // replay must not be able to discard the proof this replica already holds.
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
            body.issued_unix_ms <= MAX_SAFE_INTEGER && body.issued_unix_ms > self.last_signed_time,
            "non-increasing or invalid heartbeat timestamp"
        );
        verify_signature(&self.freshness_key, &canonical(body)?, &heartbeat.signature)?;
        // The authority has signed a different head than this replica replayed. The held
        // proof still shows what the copy was current as of; it keeps ageing through the
        // ladder (see the type's documentation) while the transport resumes from this head.
        ensure!(
            body.head == self.head,
            "heartbeat head does not match verified replay"
        );
        ensure!(
            body.pull_challenge == pull_challenge,
            "heartbeat does not match the transport or pull challenge"
        );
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

    fn heartbeat_age(&self, now: Instant) -> Option<Duration> {
        self.accepted.as_ref().and_then(|heartbeat| {
            now.checked_duration_since(heartbeat.observed_at)
                .map(|elapsed| heartbeat.initial_age.saturating_add(elapsed))
        })
    }

    /// The authority's clock as this replica can best estimate it: the signed
    /// time of the last accepted heartbeat advanced by the local monotonic
    /// clock. `None` without an accepted heartbeat, and then nothing expires.
    pub fn authority_time(&self, now: Instant) -> Option<u64> {
        let heartbeat = self.accepted.as_ref()?;
        let elapsed = now.checked_duration_since(heartbeat.observed_at)?;
        let elapsed_ms = u64::try_from(elapsed.as_millis()).ok()?;
        Some(heartbeat.signed_unix_ms.saturating_add(elapsed_ms))
    }

    /// Classify the age of the last accepted proof using the local monotonic clock.
    ///
    /// A proof [`HARD_STALE_AT`] old or older is no proof: no tree that began
    /// before it can still be live, so the copy permits nothing.
    pub fn freshness(&self, now: Instant) -> Freshness {
        match self.heartbeat_age(now) {
            Some(age) if age >= HARD_STALE_AT => Freshness::Unverified,
            age => Freshness::at_gateway(age),
        }
    }

    /// Whether the authenticated tree started before the last trusted heartbeat.
    ///
    /// This is the same computation [`Self::view`] reports as
    /// `tree_predates_heartbeat`: it consults only the heartbeat this replica
    /// accepted, never a caller-supplied liveness claim, so a stale tree cannot
    /// be talked into looking live.
    fn tree_predates_heartbeat(
        &self,
        tree_started_unix_ms: Option<u64>,
        freshness: Freshness,
    ) -> bool {
        freshness != Freshness::Unverified
            && self
                .accepted
                .as_ref()
                .zip(tree_started_unix_ms)
                .is_some_and(|(heartbeat, start)| (1..heartbeat.signed_unix_ms).contains(&start))
    }

    /// Build a gate view using selectors and tree start time from authenticated context.
    /// Supply `None` when the tree start time is unavailable or unverified.
    pub fn view(
        &self,
        selectors: &[Selector],
        tree_started_unix_ms: Option<u64>,
        now: Instant,
    ) -> Result<RevocationView, Block> {
        let listed = self.listed_at(selectors, tree_started_unix_ms, now)?;
        let freshness = self.freshness(now);
        let tree_predates_heartbeat = self.tree_predates_heartbeat(tree_started_unix_ms, freshness);
        Ok(RevocationView {
            listed,
            freshness,
            tree_predates_heartbeat,
        })
    }

    fn listed_at(
        &self,
        selectors: &[Selector],
        tree_started_unix_ms: Option<u64>,
        now: Instant,
    ) -> Result<bool, Block> {
        let authority_now = self.authority_time(now);
        if selectors.iter().any(|selector| {
            let direct_revoked = self
                .revoked
                .get(selector)
                .is_some_and(|&eff| eff.matches(tree_started_unix_ms, authority_now));
            let tenant_revoked = self
                .revoked
                .get(&Selector {
                    tenant: selector.tenant.clone(),
                    kind: Kind::Tenant,
                    value: selector.tenant.clone(),
                })
                .is_some_and(|&eff| eff.matches(tree_started_unix_ms, authority_now));
            direct_revoked || tenant_revoked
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
    ///
    /// Fails closed on any session-cutoff kill ([`Kill::session_cutoff_unix_ms`]) because no
    /// verified tree start time is provided; callers with a verified tree start timestamp should
    /// call [`Self::check_with_tree_start`] or [`Self::view`]. Without a tree start time
    /// liveness cannot be established, so during a partition only the freshness
    /// states that permit an operation unconditionally can pass here.
    pub fn check(
        &self,
        selectors: &[Selector],
        operation: Operation,
        now: Instant,
    ) -> Result<(), Block> {
        self.check_with_tree_start(selectors, None, operation, now)
    }

    /// Evaluate the revocation gate with an authenticated tree/token start timestamp (V23).
    ///
    /// Persistent kills always return [`Block::Revoked`]. Session-cutoff kills return
    /// [`Block::Revoked`] whenever `tree_started_unix_ms` is `None`, `0`, or `<= cutoff`,
    /// while permitting freshly authenticated sessions started strictly after `cutoff`.
    /// A kill past its bound ([`Kill::effective_until_unix_ms`]) by the authority's
    /// clock ([`Self::authority_time`]) no longer matches.
    ///
    /// Tree liveness is derived here from the accepted heartbeat and
    /// `tree_started_unix_ms` (the same computation [`Self::view`] reports as
    /// `tree_predates_heartbeat`); no caller-supplied liveness claim is accepted,
    /// so a tree that started after the last trusted heartbeat is refused once
    /// the freshness budget has elapsed.
    pub fn check_with_tree_start(
        &self,
        selectors: &[Selector],
        tree_started_unix_ms: Option<u64>,
        operation: Operation,
        now: Instant,
    ) -> Result<(), Block> {
        if self.listed_at(selectors, tree_started_unix_ms, now)? {
            return Err(Block::Revoked);
        }
        let freshness = self.freshness(now);
        let live_tree = self.tree_predates_heartbeat(tree_started_unix_ms, freshness);
        if freshness.permits(operation, live_tree) {
            Ok(())
        } else {
            Err(Block::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: &str = "cluster-unit";

    fn open(path: &Path) -> Authority {
        Authority::open(
            path,
            CLUSTER,
            crate::signing_key_from_seed(&[0x21; 32]).unwrap(),
            crate::signing_key_from_seed(&[0x12; 32]).unwrap(),
        )
        .unwrap()
    }

    fn operator(value: &str) -> Kill {
        Kill::operator(
            Selector {
                tenant: "acme".into(),
                kind: Kind::User,
                value: value.into(),
            },
            "operator-1",
            "drill",
        )
    }

    fn sibling_of(path: &Path, suffix: &str) -> PathBuf {
        sibling(path, suffix).unwrap()
    }

    fn mv(from: &Path, to: &Path) {
        rename_new(from, to).unwrap();
    }

    /// A compaction that fails after any of its renames stops the writer, and the
    /// recovery that RS4 and [`Authority::compact`] describe for the layout it left
    /// gives back every record the writer acknowledged.
    #[test]
    fn a_compaction_that_fails_part_way_stops_the_writer_and_recovery_loses_nothing() {
        for step in 1..=4 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("kills");
            Authority::initialize(&path).unwrap();
            let mut authority = open(&path);
            authority.kill(operator("alice")).unwrap();
            // A first compaction, so that the second has an anchor to archive.
            authority.compact().unwrap();
            authority.kill(operator("bob")).unwrap();
            let acknowledged = authority.head().clone();
            let n = acknowledged.sequence;

            COMPACTION_FAULT.with(|fault| fault.set(Some(step)));
            let failed = authority.compact();
            COMPACTION_FAULT.with(|fault| fault.set(None));
            assert!(failed.is_err(), "step {step}");
            // Nothing more is acknowledged, and no proof of the head is signed.
            assert!(authority.kill(operator("carol")).is_err(), "step {step}");
            assert!(authority.heartbeat(unix_ms().unwrap()).is_err());
            assert!(authority.sign_snapshot(unix_ms().unwrap()).is_err());
            drop(authority);

            let anchor = anchor_path(&path).unwrap();
            let staged_anchor = sibling_of(&path, ".anchor.tmp");
            let staged_segment = sibling_of(&path, ".segment.tmp");
            let archived_journal = sibling_of(&path, &format!(".archived-{n}"));
            if step < 4 {
                // The layout part-way never opens.
                assert!(
                    Authority::open(
                        &path,
                        CLUSTER,
                        crate::signing_key_from_seed(&[0x21; 32]).unwrap(),
                        crate::signing_key_from_seed(&[0x12; 32]).unwrap(),
                    )
                    .is_err(),
                    "step {step}"
                );
            }
            // The documented recovery for each layout.
            if step <= 1 {
                mv(&staged_anchor, &anchor);
            }
            if step <= 2 {
                mv(&path, &archived_journal);
            }
            if step <= 3 {
                mv(&staged_segment, &path);
            }
            let recovered = open(&path);
            assert_eq!(recovered.head(), &acknowledged, "step {step}");
            assert_eq!(recovered.base(), &acknowledged, "step {step}");
            assert_eq!(recovered.in_force(unix_ms().unwrap()).total, 2);
            assert!(
                sibling_of(&path, &format!(".anchor.archived-{n}")).exists(),
                "step {step}"
            );
            // The archived segment is complete: its last record is the anchor head.
            let archived = std::fs::read(&archived_journal).unwrap();
            let last_line = archived
                .strip_suffix(b"\n")
                .and_then(|lines| lines.rsplit(|byte| *byte == b'\n').next())
                .unwrap();
            let last: Record<Kill> = serde_json::from_slice(last_line).unwrap();
            assert_eq!(Some(last.hash), acknowledged.hash, "step {step}");
        }
    }

    /// The undo path for a stop after step 1: the previous anchor goes back.
    #[test]
    fn a_compaction_stopped_after_archiving_the_anchor_can_be_undone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kills");
        Authority::initialize(&path).unwrap();
        let mut authority = open(&path);
        authority.kill(operator("alice")).unwrap();
        authority.compact().unwrap();
        authority.kill(operator("bob")).unwrap();
        let acknowledged = authority.head().clone();
        COMPACTION_FAULT.with(|fault| fault.set(Some(1)));
        assert!(authority.compact().is_err());
        COMPACTION_FAULT.with(|fault| fault.set(None));
        drop(authority);
        mv(
            &sibling_of(
                &path,
                &format!(".anchor.archived-{}", acknowledged.sequence),
            ),
            &anchor_path(&path).unwrap(),
        );
        let mut recovered = open(&path);
        assert_eq!(recovered.head(), &acknowledged);
        assert_eq!(recovered.base().sequence, 1);
        // The stale staged files do not stop the next compaction.
        recovered.compact().unwrap();
        assert_eq!(recovered.base(), &acknowledged);
    }

    /// A snapshot holding more than `MAX_ENTRIES` records is one no replica reads:
    /// it is refused when signed, and compaction moves nothing.
    #[test]
    fn a_snapshot_with_more_entries_than_a_replica_reads_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kills");
        Authority::initialize(&path).unwrap();
        let mut authority = open(&path);
        let record = authority.kill(operator("alice")).unwrap();
        // Entries in force at once are bounded by admission at the authority's clock;
        // more can be in force at an earlier time. Stand in for that state.
        for index in 0..MAX_ENTRIES {
            let mut extra = record.clone();
            extra.body.payload.selector.value = format!("user-{index}");
            authority.revoked.insert(
                extra.body.payload.selector.clone(),
                SelectorState {
                    effective: Effective::Persistent,
                    origin: KillOrigin::Operator,
                    record: RecordRef::Anchored(index),
                },
            );
            authority.anchored.push(extra);
        }
        let error = authority.sign_snapshot(unix_ms().unwrap()).unwrap_err();
        assert!(error.to_string().contains("more than a snapshot holds"));
        let before = std::fs::read(&path).unwrap();
        assert!(authority.compact().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!anchor_path(&path).unwrap().exists());
        assert!(!sibling_of(&path, ".anchor.tmp").exists());
        // Nothing was moved, so the writer goes on.
        authority.heartbeat(unix_ms().unwrap()).unwrap();
    }
}
