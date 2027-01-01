//! Signed local revocation statements and the gateway freshness ladder.

use std::collections::{BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tatarus_core::{
    BackendName, Namespace, PodUid, Sha256Digest, SpiffeId, Subject, ToolName, Txn,
};
use tatarus_crypto::{PublicKey, SigningKey};
use tatarus_trust::{ObservedVersions, VersionGuard};

use crate::local_file;
pub use crate::signed::{Head, Record, monotonic_ns};
use crate::signed::{
    Journal, MAX_RECORD_BYTES, MAX_SAFE_INTEGER, canonical, repair_torn_tail, require_ed25519,
    sha256, validate_id, verify_signature,
};
pub use tatarus_revocation::{Freshness, Operation, RevocationView};

// One authority stream per service state directory. A change of cluster must not
// select an unused checkpoint and silently make an older authority look fresh.
const STREAM: &str = "revocation-stream-v1";
const RECORD_DOMAIN: &str = "nexus-tatarusgate/revocation-entry/v1";
const HEARTBEAT_DOMAIN: &str = "nexus-tatarusgate/revocation-heartbeat/v1";
const ACK_DOMAIN: &str = "nexus-tatarusgate/revocation-ack/v1";
const ROLLOVER_DOMAIN: &str = "nexus-tatarusgate/revocation-rollover/v1";
/// One full legacy history plus 30 days of minute drills, the original
/// automated pool and emergency headroom. No entry is ever retired.
pub const MAX_ENTRIES: usize = 63_200;
/// Extra operator capacity is never available to automated callers (V22).
pub const DEFAULT_OPERATOR_RESERVE: usize = MAX_ENTRIES - 8_000;
/// Slots a default-policy operator drill must leave for real incidents.
pub const EMERGENCY_RESERVE: usize = 2_000;
/// Default per-tenant cap on automated revocation entries (V22).
pub const DEFAULT_PER_TENANT_AUTOMATED_CAP: usize = 1_000;
/// Automated quota at or above this share of the pool, or of one tenant's cap, is alerted.
pub const AUTOMATED_QUOTA_ALERT_PERCENT: u64 = 80;
/// Longest delegation tree, in milliseconds. A session cutoff older than this no longer
/// covers a live tree, so it leaves the automated quota. This is
/// `tatarus_core::delegation::TREE_MAX_TTL` (eight hours), copied so this crate does not
/// take a dependency on the vocabulary crate.
pub const MAX_TREE_LIFE_MS: u64 = 8 * 60 * 60 * 1_000;
const MAX_CLOCK_SKEW_MS: u64 = 500;

/// Maximum number of signed records returned by one pull.
pub const PULL_PAGE_ENTRIES: usize = 64;

/// Maximum reviewed reservation for a retained revocation history (512 MiB).
/// Increasing it is a resource-policy change, not a way to discard existing kills.
pub const MAX_JOURNAL_RESERVATION_BYTES: u64 = 512 * 1024 * 1024;
/// Per-entry reservation for signed bytes and retained authority/replica state.
/// Every encoded record is at most 8 KiB. Kill strings are independently bounded
/// to 256 bytes; this also leaves room for their retained selector/index copies.
pub const JOURNAL_BYTES_PER_ENTRY: u64 = 8 * 1024;

/// Explicit capacity plan shared by an authority and all of its subscribers.
///
/// No history is removed. A reader with a smaller plan refuses additional entries
/// and loses freshness rather than forgetting a kill. The reservation is a
/// conservative planning bound, not a promise about a process's total RSS.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JournalBudget {
    /// Maximum number of retained signed entries, including superseded kills.
    pub max_entries: usize,
    /// At least 8 KiB per entry, at most 512 MiB for one retained history.
    pub reserved_bytes: u64,
}

impl JournalBudget {
    /// Existing deployments keep the 63,200-entry plan unless explicitly changed.
    pub const DEFAULT: Self = Self {
        max_entries: MAX_ENTRIES,
        reserved_bytes: MAX_ENTRIES as u64 * JOURNAL_BYTES_PER_ENTRY,
    };

    /// Validate a finite reservation before any journal is opened or replayed.
    pub fn new(max_entries: usize, reserved_bytes: u64) -> Result<Self> {
        let entries = u64::try_from(max_entries)?;
        let required = entries.checked_mul(JOURNAL_BYTES_PER_ENTRY);
        ensure!(
            entries > 0
                && reserved_bytes <= MAX_JOURNAL_RESERVATION_BYTES
                && required.is_some_and(|bytes| bytes <= reserved_bytes),
            "journal budget requires 8 KiB per entry and at most 512 MiB"
        );
        Ok(Self {
            max_entries,
            reserved_bytes,
        })
    }

    /// Revalidate a document decoded from configuration or supplied by a caller.
    pub fn validate(self) -> Result<Self> {
        Self::new(self.max_entries, self.reserved_bytes)
    }
}

impl Default for JournalBudget {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Admission policy separating operator reserve from automated tenant bursts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityCapacity {
    /// Maximum total entries, bounded by the explicit byte reservation.
    pub max_entries: usize,
    /// Conservative reservation for this complete retained history.
    pub reserved_bytes: u64,
    /// Entries reserved exclusively for [`KillOrigin::Operator`] kills.
    pub operator_reserve: usize,
    /// Maximum [`KillOrigin::Automated`] entries any single tenant may occupy.
    pub per_tenant_automated_cap: usize,
}

impl AuthorityCapacity {
    /// 63,200 rows, including at most 8,000 automated and 1,000 per tenant.
    pub const DEFAULT: Self = Self {
        max_entries: MAX_ENTRIES,
        reserved_bytes: JournalBudget::DEFAULT.reserved_bytes,
        operator_reserve: DEFAULT_OPERATOR_RESERVE,
        per_tenant_automated_cap: DEFAULT_PER_TENANT_AUTOMATED_CAP,
    };

    /// Keep the default automated pool and emergency reserve even for a larger journal.
    pub fn for_journal(budget: JournalBudget) -> Result<Self> {
        let automated = Self::DEFAULT.automated_pool_limit();
        let reserve = budget.max_entries.saturating_sub(automated);
        ensure!(
            reserve >= EMERGENCY_RESERVE,
            "journal must preserve the automated pool and emergency reserve"
        );
        Self::with_budget(budget, reserve, DEFAULT_PER_TENANT_AUTOMATED_CAP)
    }

    /// Validate a custom quota within the default 63,200-entry reservation.
    pub fn new(
        max_entries: usize,
        operator_reserve: usize,
        per_tenant_automated_cap: usize,
    ) -> Result<Self> {
        ensure!(
            max_entries <= MAX_ENTRIES,
            "larger histories require an explicit journal budget"
        );
        Self::with_budget(
            JournalBudget::new(max_entries, JournalBudget::DEFAULT.reserved_bytes)?,
            operator_reserve,
            per_tenant_automated_cap,
        )
    }

    /// Adopt an explicit reservation without deleting history or changing quotas.
    pub fn with_budget(
        budget: JournalBudget,
        operator_reserve: usize,
        per_tenant_automated_cap: usize,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        let max_entries = budget.max_entries;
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
            reserved_bytes: budget.reserved_bytes,
            operator_reserve,
            per_tenant_automated_cap,
        })
    }

    /// Maximum combined entries available to automated writes across all tenants.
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

/// Provisioned-tenant automated revocation floor preventing noisy tenants from
/// starving sibling tenants out of the shared automated pool (`I8`).
///
/// When installed via [`Authority::with_tenant_floor`]:
/// - Only tenants listed in `provisioned_tenants` may consume automated slots.
/// - Every provisioned tenant is guaranteed at least `per_tenant_reserved_floor`
///   physical automated journal rows per generation, protected against burst
///   consumption by all other tenants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TenantFloorPolicy {
    provisioned_tenants: BTreeSet<String>,
    per_tenant_reserved_floor: usize,
}

impl TenantFloorPolicy {
    /// Constructs a validated tenant floor policy.
    ///
    /// # Errors
    /// Fails if no tenants are provided, any tenant name is invalid, or
    /// `per_tenant_reserved_floor` is zero.
    pub fn new(
        provisioned_tenants: impl IntoIterator<Item = String>,
        per_tenant_reserved_floor: usize,
    ) -> Result<Self> {
        ensure!(
            per_tenant_reserved_floor > 0,
            "per_tenant_reserved_floor must be at least 1"
        );
        let mut set = BTreeSet::new();
        for tenant in provisioned_tenants {
            validate_id(&tenant)?;
            set.insert(tenant);
        }
        ensure!(
            !set.is_empty(),
            "tenant floor policy requires at least one provisioned tenant"
        );
        Ok(Self {
            provisioned_tenants: set,
            per_tenant_reserved_floor,
        })
    }

    /// The provisioned tenant set eligible for automated writes.
    #[must_use]
    pub const fn provisioned_tenants(&self) -> &BTreeSet<String> {
        &self.provisioned_tenants
    }

    /// Physical automated slots reserved exclusively for each provisioned tenant.
    #[must_use]
    pub const fn per_tenant_reserved_floor(&self) -> usize {
        self.per_tenant_reserved_floor
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RolloverBody {
    domain: String,
    cluster: String,
    previous_head: Head,
    next_head: Head,
    compacted_at_unix_ms: u64,
    records_retained: u64,
    records_reclaimed: u64,
}

/// Authority-signed attestation linking a compacted revocation journal
/// generation (`next_head`) back to the prior generation's verified tip
/// (`previous_head`) (`I8`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRolloverCertificate {
    body: RolloverBody,
    signature: String,
}

impl GenerationRolloverCertificate {
    /// Verifies the rollover attestation against the authority's pinned entry
    /// verification key and expected cluster identifier.
    ///
    /// # Errors
    /// Fails if domain, cluster, clock range, or Ed25519 signature check fails.
    pub fn verify(&self, expected_cluster: &str, key: &PublicKey) -> Result<()> {
        ensure!(
            self.body.domain == ROLLOVER_DOMAIN && self.body.cluster == expected_cluster,
            "wrong revocation generation rollover scope"
        );
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&self.body.compacted_at_unix_ms),
            "invalid rollover timestamp"
        );
        verify_signature(key, &canonical(&self.body)?, &self.signature)
    }

    /// Tip of the superseded journal generation.
    #[must_use]
    pub const fn previous_head(&self) -> &Head {
        &self.body.previous_head
    }

    /// Tip of the newly compacted journal generation.
    #[must_use]
    pub const fn next_head(&self) -> &Head {
        &self.body.next_head
    }

    /// Unix millisecond timestamp used to prune expired session cutoffs.
    #[must_use]
    pub const fn compacted_at_unix_ms(&self) -> u64 {
        self.body.compacted_at_unix_ms
    }
}

/// Outcome of [`Authority::compact_generation`].
#[derive(Clone, Debug)]
pub struct GenerationCompactionReport {
    /// Verified tip of the superseded journal before compaction.
    pub previous_head: Head,
    /// Verified tip of the newly compacted journal generation.
    pub next_head: Head,
    /// Live effective entries carried forward into the new generation.
    pub records_retained: usize,
    /// Superseded or expired rows reclaimed from disk and physical quota.
    pub records_reclaimed: usize,
    /// Authority-signed certificate attesting the rollover lineage.
    pub certificate: GenerationRolloverCertificate,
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

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Transaction => "transaction",
            Self::Workload => "workload",
            Self::Instance => "instance",
            Self::User => "user",
            Self::LogicalAgent => "logical agent",
            Self::Tool => "tool",
            Self::Backend => "backend",
        }
    }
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
    /// The selector of one tool on one backend.
    ///
    /// A tool name is unique only within its backend, so the value is
    /// `<backend>/<tool>`. Neither name can hold a `/`, so the value reads
    /// back one way. Every component that names a tool in a selector builds it
    /// here or reads it with [`Self::tool_parts`]: the enforcement point that
    /// matches a call against the list and the Token Service that refuses a
    /// mint must mean the same tool by the same entry.
    #[must_use]
    pub fn tool(tenant: impl Into<String>, backend: &BackendName, tool: &ToolName) -> Self {
        Self {
            tenant: tenant.into(),
            kind: Kind::Tool,
            value: format!("{backend}/{tool}"),
        }
    }

    /// The backend and the tool a [`Kind::Tool`] selector names, or `None`
    /// when this is another kind or the value is not `<backend>/<tool>`.
    #[must_use]
    pub fn tool_parts(&self) -> Option<(BackendName, ToolName)> {
        if self.kind != Kind::Tool {
            return None;
        }
        let (backend, tool) = self.value.split_once('/')?;
        Some((
            BackendName::parse(backend).ok()?,
            ToolName::parse(tool).ok()?,
        ))
    }

    /// Whether the value is an identifier of its kind, spelled as the
    /// components that match on it spell it.
    ///
    /// The list is matched by exact text at an enforcement point and is parsed
    /// into typed identifiers by the Token Service, which stops minting when
    /// it meets an entry it cannot read. An entry is only ever added, so a
    /// misspelt one would either match nothing or stop every mint until the
    /// journal is replaced. The authority therefore refuses one at admission.
    /// Replay does not apply this rule: a journal written before it existed
    /// must still open.
    ///
    /// # Errors
    /// Names the kind whose form the value does not have.
    pub fn check_readable(&self) -> Result<()> {
        let readable = match self.kind {
            Kind::Tenant => Namespace::parse(&self.value).is_ok(),
            Kind::Transaction => Txn::parse(&self.value).is_ok(),
            Kind::Workload => SpiffeId::parse(&self.value).is_ok(),
            Kind::Instance => PodUid::parse(&self.value).is_ok(),
            Kind::User => Subject::parse(&self.value).is_ok(),
            // A label is free text within the identifier alphabet, which
            // `validate` has checked.
            Kind::LogicalAgent => true,
            Kind::Backend => BackendName::parse(&self.value).is_ok(),
            Kind::Tool => self.tool_parts().is_some(),
        };
        ensure!(
            readable,
            "the value is not a {} identifier{}",
            self.kind.label(),
            if self.kind == Kind::Tool {
                "; name a tool as <backend>/<tool>"
            } else {
                ""
            }
        );
        Ok(())
    }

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
    /// Stable operator- or issuer-supplied reason. The default authority
    /// restricts operator writes marked exactly `drill` to protect emergencies.
    pub reason_code: String,
    /// Write origin class governing journal admission quotas (V22).
    ///
    /// The v1 record hash omits the operator default. Only the request
    /// encoding may emit an explicit operator field.
    #[serde(default, skip_serializing_if = "KillOrigin::is_operator")]
    pub origin: KillOrigin,
    /// Optional session-ending cutoff timestamp in Unix milliseconds (V23).
    ///
    /// - `None`: persistent revocation (account deactivation or manual operator kill;
    ///   blocks all calls regardless of tree start time until explicitly lifted).
    /// - `Some(cutoff_unix_ms)`: session-ending IdP cutoff (`Kind::User` only); blocks
    ///   trees/tokens started at or before `cutoff_unix_ms` (or with unverified start time)
    ///   while allowing freshly authenticated sessions started strictly after `cutoff_unix_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cutoff_unix_ms: Option<u64>,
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
        }
        Ok(())
    }
}

fn record_covers_request(committed: &Kill, requested: &Kill) -> bool {
    if committed.selector != requested.selector {
        return false;
    }
    match (
        committed.session_cutoff_unix_ms,
        requested.session_cutoff_unix_ms,
    ) {
        // A persistent kill is strictly stronger than any persistent or cutoff request.
        (None, _) => true,
        // A session cutoff never satisfies a persistent-kill request.
        (Some(_), None) => false,
        // A newer or equal cutoff covers an older or equal cutoff request.
        (Some(committed_cutoff), Some(requested_cutoff)) => committed_cutoff >= requested_cutoff,
    }
}

/// A request to commit a revocation to one pinned authority.
///
/// A request without `kill.origin` defaults to [`KillOrigin::Automated`]. A stored
/// journal record that omits the field stays [`KillOrigin::Operator`], which
/// is the canonical form written before the field existed. An explicit
/// `operator` or `automated` value is kept.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KillRequest {
    /// Identifier of the target authority's cluster.
    pub cluster: String,
    /// Raw Ed25519 verification key pinned by the client.
    pub authority_key: [u8; 32],
    /// Statement the client is submitting.
    #[serde(with = "SubmittedKill")]
    pub kill: Kill,
    /// Generate a new unpredictable challenge for each request.
    pub challenge: [u8; 32],
}

// Keep the request and signed journal encodings distinct. A remote derive
// uses the same Rust fields in both directions without cloning the statement.
#[derive(Deserialize, Serialize)]
#[serde(remote = "Kill", deny_unknown_fields)]
struct SubmittedKill {
    selector: Selector,
    owner: String,
    reason_code: String,
    #[serde(default = "automated_origin")]
    origin: KillOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_cutoff_unix_ms: Option<u64>,
}

const fn automated_origin() -> KillOrigin {
    KillOrigin::Automated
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EffectiveKill {
    Persistent,
    SessionCutoff(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SelectorState {
    effective: EffectiveKill,
    record_index: usize,
}

/// Single writer that replays, persists and signs the local revocation list.
pub struct Authority {
    cluster: String,
    journal: Journal<Kill>,
    freshness_key: SigningKey,
    capacity: AuthorityCapacity,
    tenant_floor: Option<TenantFloorPolicy>,
    entries: Vec<Record<Kill>>,
    // Physical usage, including expired or superseded session cutoffs.
    automated_written: usize,
    revoked: HashMap<Selector, SelectorState>,
}

/// Result of a verified repair of the local revocation journal.
#[derive(Debug, Serialize)]
pub struct RepairReport {
    /// Tip of the complete signed history after repair.
    pub head: Head,
    /// Number of bytes removed from the incomplete final line.
    pub removed_bytes: u64,
}

fn next_effective_kill(existing: Option<EffectiveKill>, payload: &Kill) -> Result<EffectiveKill> {
    payload.validate()?;
    let incoming = match payload.session_cutoff_unix_ms {
        None => EffectiveKill::Persistent,
        Some(cutoff) => EffectiveKill::SessionCutoff(cutoff),
    };
    match (existing, incoming) {
        (None, next) => Ok(next),
        (Some(EffectiveKill::Persistent), _) => {
            bail!("duplicate or downgrade kill for persistent selector in journal")
        }
        (Some(EffectiveKill::SessionCutoff(_)), EffectiveKill::Persistent) => {
            Ok(EffectiveKill::Persistent)
        }
        (Some(EffectiveKill::SessionCutoff(prev)), EffectiveKill::SessionCutoff(next)) => {
            ensure!(next > prev, "non-increasing session cutoff in journal");
            Ok(EffectiveKill::SessionCutoff(next))
        }
    }
}

fn verify_kill_transition(
    record: &Record<Kill>,
    revoked: &mut HashMap<Selector, EffectiveKill>,
) -> Result<()> {
    let existing = revoked.get(&record.body.payload.selector).copied();
    let next = next_effective_kill(existing, &record.body.payload)?;
    revoked.insert(record.body.payload.selector.clone(), next);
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

fn drill_slots(free: usize, automated_remaining: usize) -> usize {
    free.saturating_sub(automated_remaining)
        .saturating_sub(EMERGENCY_RESERVE)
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
        Self::repair_torn_tail_with_budget(path, cluster, key, checkpoint, JournalBudget::DEFAULT)
    }

    /// Repair without changing the explicit retained-history capacity plan.
    pub fn repair_torn_tail_with_budget(
        path: &Path,
        cluster: &str,
        key: &PublicKey,
        checkpoint: &Head,
        budget: JournalBudget,
    ) -> Result<RepairReport> {
        let budget = budget.validate()?;
        let mut revoked = HashMap::new();
        let (head, removed_bytes) = repair_torn_tail(
            path,
            RECORD_DOMAIN,
            cluster,
            key,
            budget.max_entries,
            checkpoint,
            |record| verify_kill_transition(&record, &mut revoked),
        )?;
        Ok(RepairReport {
            head,
            removed_bytes,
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
    pub fn open_with_checkpoint_and_capacity(
        path: &Path,
        cluster: &str,
        entry_key: SigningKey,
        freshness_key: SigningKey,
        checkpoint: Option<&Head>,
        capacity: AuthorityCapacity,
    ) -> Result<Self> {
        let capacity = AuthorityCapacity::with_budget(
            JournalBudget::new(capacity.max_entries, capacity.reserved_bytes)?,
            capacity.operator_reserve,
            capacity.per_tenant_automated_cap,
        )?;
        require_distinct_keys(&entry_key.public_key(), &freshness_key.public_key())?;
        if let Some(checkpoint) = checkpoint {
            ensure!(
                checkpoint.is_checkpoint(capacity.max_entries),
                "invalid revocation checkpoint"
            );
        }
        let mut entries = Vec::new();
        let mut automated_written = 0_usize;
        let mut revoked: HashMap<Selector, SelectorState> = HashMap::new();
        let journal = Journal::open(
            path,
            RECORD_DOMAIN,
            cluster,
            entry_key,
            capacity.max_entries,
            false,
            |record: Record<Kill>| {
                let existing = revoked
                    .get(&record.body.payload.selector)
                    .map(|state| state.effective);
                let next = next_effective_kill(existing, &record.body.payload)?;
                let record_index = entries.len();
                revoked.insert(
                    record.body.payload.selector.clone(),
                    SelectorState {
                        effective: next,
                        record_index,
                    },
                );
                if record.body.payload.origin == KillOrigin::Automated {
                    automated_written = automated_written.saturating_add(1);
                }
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
            capacity,
            tenant_floor: None,
            entries,
            automated_written,
            revoked,
        })
    }

    /// Configures a provisioned-tenant reserved floor inside the automated pool
    /// (`I8`), guaranteeing each provisioned tenant at least
    /// `policy.per_tenant_reserved_floor()` physical automated rows per
    /// generation and rejecting automated writes for unprovisioned tenants.
    ///
    /// # Errors
    /// Fails if the per-tenant floor exceeds `per_tenant_automated_cap`, or if
    /// `provisioned_tenants.len() * per_tenant_reserved_floor` exceeds the
    /// automated pool capacity.
    pub fn with_tenant_floor(mut self, policy: TenantFloorPolicy) -> Result<Self> {
        ensure!(
            policy.per_tenant_reserved_floor <= self.capacity.per_tenant_automated_cap,
            "per_tenant_reserved_floor cannot exceed per_tenant_automated_cap"
        );
        let total_reserved = policy
            .provisioned_tenants
            .len()
            .checked_mul(policy.per_tenant_reserved_floor)
            .ok_or_else(|| anyhow::anyhow!("reserved tenant floor total overflowed"))?;
        ensure!(
            total_reserved <= self.capacity.automated_pool_limit(),
            "combined provisioned tenant floors exceed automated pool capacity"
        );
        let physical = self.physical_automated_by_tenant();
        let mut unmet_reserved = 0usize;
        for tenant in &policy.provisioned_tenants {
            let used = physical.get(tenant.as_str()).copied().unwrap_or(0);
            unmet_reserved = unmet_reserved
                .checked_add(policy.per_tenant_reserved_floor.saturating_sub(used))
                .ok_or_else(|| anyhow::anyhow!("unmet reserved tenant floor total overflowed"))?;
        }
        let remaining_pool = self.remaining_automated_pool_slots();
        ensure!(
            unmet_reserved <= remaining_pool,
            "remaining automated pool capacity ({remaining_pool}) cannot satisfy unmet provisioned \
             tenant floors ({unmet_reserved}); compact the journal or expand capacity first"
        );
        self.tenant_floor = Some(policy);
        Ok(self)
    }

    /// Returns the configured provisioned-tenant floor policy, if any.
    #[must_use]
    pub const fn tenant_floor(&self) -> Option<&TenantFloorPolicy> {
        self.tenant_floor.as_ref()
    }

    /// Return the configured V22 capacity policy for this authority.
    #[must_use]
    pub const fn capacity(&self) -> AuthorityCapacity {
        self.capacity
    }

    /// Return remaining journal slots available to [`KillOrigin::Operator`] kills.
    #[must_use]
    pub fn remaining_operator_slots(&self) -> usize {
        self.capacity.max_entries.saturating_sub(self.entries.len())
    }

    /// Return the automated slots that are free: what is left of the automated pool, or of
    /// the journal where operator kills have taken more than their reserve.
    ///
    /// An operator's gauge for known limit I8. When [`Self::with_tenant_floor`] is configured,
    /// each provisioned tenant's reserved floor is protected inside this pool; superseded and
    /// expired cutoffs still occupy real journal rows until [`Self::compact_generation`] rolls
    /// the journal over.
    #[must_use]
    pub fn remaining_automated_pool_slots(&self) -> usize {
        let pool = self
            .capacity
            .automated_pool_limit()
            .saturating_sub(self.automated_written);
        self.remaining_operator_slots().min(pool)
    }

    /// Capacity for operator kills with reason `drill` at the current head.
    /// Journal plans using the standard automated quotas preserve the unused
    /// pool and emergency reserve, independent of the volume size. Library
    /// callers with custom quotas control their own drill allowances.
    #[must_use]
    pub fn remaining_drill_slots(&self) -> usize {
        if self.capacity.automated_pool_limit() != AuthorityCapacity::DEFAULT.automated_pool_limit()
            || self.capacity.per_tenant_automated_cap != DEFAULT_PER_TENANT_AUTOMATED_CAP
        {
            return self.remaining_operator_slots();
        }
        drill_slots(
            self.remaining_operator_slots(),
            self.remaining_automated_pool_slots(),
        )
    }

    /// Return remaining automated slots available to `tenant` under V22 pool,
    /// per-tenant cap, and any configured [`TenantFloorPolicy`], with nobody
    /// else writing in between.
    #[must_use]
    pub fn remaining_automated_slots_for_tenant(&self, tenant: &str) -> usize {
        let free = self.remaining_automated_pool_slots();
        let available_pool = if let Some(policy) = &self.tenant_floor {
            if !policy.provisioned_tenants.contains(tenant) {
                return 0;
            }
            let reserved_for_others = self.reserved_automated_for_other_tenants(policy, tenant);
            free.saturating_sub(reserved_for_others)
        } else {
            free
        };
        let by_tenant = self.automated_occupancy(unix_ms().unwrap_or(0));
        let tenant_used = by_tenant.get(tenant).copied().unwrap_or(0);
        let tenant_remaining = self
            .capacity
            .per_tenant_automated_cap
            .saturating_sub(tenant_used);
        available_pool.min(tenant_remaining)
    }

    /// Physical automated journal rows written per tenant in the current
    /// generation (including superseded and expired cutoffs).
    fn physical_automated_by_tenant(&self) -> HashMap<&str, usize> {
        let mut by_tenant: HashMap<&str, usize> = HashMap::new();
        for record in &self.entries {
            if record.body.payload.origin != KillOrigin::Automated {
                continue;
            }
            let count = by_tenant
                .entry(record.body.payload.selector.tenant.as_str())
                .or_insert(0);
            *count = count.saturating_add(1);
        }
        by_tenant
    }

    /// Physical automated slots currently owed to all provisioned tenants
    /// other than `tenant` so their guaranteed floors cannot be starved.
    fn reserved_automated_for_other_tenants(
        &self,
        policy: &TenantFloorPolicy,
        tenant: &str,
    ) -> usize {
        let physical = self.physical_automated_by_tenant();
        let mut reserved = 0usize;
        for other in &policy.provisioned_tenants {
            if other == tenant {
                continue;
            }
            let used = physical.get(other.as_str()).copied().unwrap_or(0);
            reserved =
                reserved.saturating_add(policy.per_tenant_reserved_floor.saturating_sub(used));
        }
        reserved
    }

    /// Whether automated occupancy is at or above [`AUTOMATED_QUOTA_ALERT_PERCENT`] of the
    /// shared pool or of any tenant's cap.
    #[must_use]
    pub fn automated_quota_alert(&self) -> bool {
        let pool = self.capacity.automated_pool_limit();
        let used = pool.saturating_sub(self.remaining_automated_pool_slots()) as u64;
        let pool = pool as u64;
        let percent = AUTOMATED_QUOTA_ALERT_PERCENT;
        if pool > 0 && used.saturating_mul(100) >= pool.saturating_mul(percent) {
            return true;
        }
        let cap = self.capacity.per_tenant_automated_cap as u64;
        cap > 0
            && self
                .automated_occupancy(unix_ms().unwrap_or(0))
                .values()
                .any(|used| (*used as u64).saturating_mul(100) >= cap.saturating_mul(percent))
    }

    /// Automated records that still occupy quota: the effective record for its selector,
    /// and, for a session cutoff, one a live tree could still be under.
    fn automated_occupancy(&self, now_ms: u64) -> HashMap<String, usize> {
        let mut by_tenant: HashMap<String, usize> = HashMap::new();
        for (index, record) in self.entries.iter().enumerate() {
            if !self.occupies_automated_slot(index, &record.body.payload, now_ms) {
                continue;
            }
            let count = by_tenant
                .entry(record.body.payload.selector.tenant.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
        }
        by_tenant
    }

    fn occupies_automated_slot(&self, index: usize, kill: &Kill, now_ms: u64) -> bool {
        if kill.origin != KillOrigin::Automated {
            return false;
        }
        let Some(state) = self.revoked.get(&kill.selector) else {
            return false;
        };
        if state.record_index != index {
            return false;
        }
        match kill.session_cutoff_unix_ms {
            None => true,
            Some(cutoff) => now_ms < cutoff.saturating_add(MAX_TREE_LIFE_MS),
        }
    }

    /// Compacts the current journal into a brand-new signed journal generation
    /// at `next_path`, carrying forward every persistent revocation and every
    /// unexpired session cutoff (`cutoff + MAX_TREE_LIFE_MS > now_ms`), and
    /// reclaiming superseded and expired physical rows (`I8`).
    ///
    /// Returns a [`GenerationCompactionReport`] containing an authority-signed
    /// [`GenerationRolloverCertificate`] linking `previous_head` to `next_head`.
    /// On failure before the durable swap, the current journal stays untouched.
    ///
    /// # Errors
    /// Fails if `now_ms` is out of range, the current journal is unhealthy,
    /// `next_path` already exists or cannot be durably written/synced, or
    /// signing the rollover certificate fails.
    pub fn compact_generation(
        &mut self,
        next_path: &Path,
        now_ms: u64,
    ) -> Result<GenerationCompactionReport> {
        ensure!(
            (1..=MAX_SAFE_INTEGER).contains(&now_ms),
            "invalid compaction timestamp"
        );
        self.journal.require_healthy()?;

        let original_len = self.entries.len();
        let mut retained_payloads = Vec::new();
        for (index, record) in self.entries.iter().enumerate() {
            let kill = &record.body.payload;
            let Some(state) = self.revoked.get(&kill.selector) else {
                continue;
            };
            if state.record_index != index {
                continue;
            }
            let keep = match kill.session_cutoff_unix_ms {
                None => true,
                Some(cutoff) => now_ms < cutoff.saturating_add(MAX_TREE_LIFE_MS),
            };
            if keep {
                retained_payloads.push(kill.clone());
            }
        }
        let records_retained = retained_payloads.len();
        let records_reclaimed = original_len.saturating_sub(records_retained);

        let (previous_head, next_records) =
            self.journal.roll_over_into(next_path, retained_payloads)?;
        let next_head = self.journal.head().clone();

        let mut next_revoked: HashMap<Selector, SelectorState> =
            HashMap::with_capacity(next_records.len());
        let mut next_automated_written = 0usize;
        for (index, record) in next_records.iter().enumerate() {
            let effective = match record.body.payload.session_cutoff_unix_ms {
                None => EffectiveKill::Persistent,
                Some(cutoff) => EffectiveKill::SessionCutoff(cutoff),
            };
            next_revoked.insert(
                record.body.payload.selector.clone(),
                SelectorState {
                    effective,
                    record_index: index,
                },
            );
            if record.body.payload.origin == KillOrigin::Automated {
                next_automated_written = next_automated_written.saturating_add(1);
            }
        }
        self.entries = next_records;
        self.revoked = next_revoked;
        self.automated_written = next_automated_written;

        let body = RolloverBody {
            domain: ROLLOVER_DOMAIN.into(),
            cluster: self.cluster.clone(),
            previous_head: previous_head.clone(),
            next_head: next_head.clone(),
            compacted_at_unix_ms: now_ms,
            records_retained: u64::try_from(records_retained)?,
            records_reclaimed: u64::try_from(records_reclaimed)?,
        };
        let signature = hex::encode(self.journal.signing_key()?.sign(&canonical(&body)?)?);
        let certificate = GenerationRolloverCertificate { body, signature };

        Ok(GenerationCompactionReport {
            previous_head,
            next_head,
            records_retained,
            records_reclaimed,
            certificate,
        })
    }

    fn check_admission(&self, kill: &Kill) -> Result<()> {
        ensure!(
            self.entries.len() < self.capacity.max_entries,
            "revocation journal capacity exhausted"
        );
        match kill.origin {
            KillOrigin::Operator => {
                // The reason can only narrow operator admission. It never
                // upgrades an automated request or affects verified replay.
                ensure!(
                    kill.reason_code != "drill" || self.remaining_drill_slots() > 0,
                    "revocation drill budget exhausted"
                );
                Ok(())
            }
            KillOrigin::Automated => {
                let pool_free = self.remaining_automated_pool_slots();
                ensure!(
                    pool_free > 0,
                    "automated revocation pool exhausted; remaining capacity reserved for operator kills"
                );
                if let Some(policy) = &self.tenant_floor {
                    ensure!(
                        policy.provisioned_tenants.contains(&kill.selector.tenant),
                        "tenant is not in the provisioned automated revocation floor set"
                    );
                    let reserved_for_others =
                        self.reserved_automated_for_other_tenants(policy, &kill.selector.tenant);
                    ensure!(
                        pool_free > reserved_for_others,
                        "automated revocation capacity reserved for other provisioned tenants' floors"
                    );
                }
                let now_ms = unix_ms().unwrap_or(0);
                let by_tenant = self.automated_occupancy(now_ms);
                // A newer cutoff for a selector that already holds a slot replaces it.
                let replaces = self
                    .revoked
                    .get(&kill.selector)
                    .and_then(|state| {
                        self.entries
                            .get(state.record_index)
                            .map(|record| (state.record_index, record))
                    })
                    .is_some_and(|(index, record)| {
                        self.occupies_automated_slot(index, &record.body.payload, now_ms)
                    });
                let tenant_used = by_tenant
                    .get(&kill.selector.tenant)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(usize::from(replaces));
                ensure!(
                    tenant_used < self.capacity.per_tenant_automated_cap,
                    "per-tenant automated revocation capacity exhausted"
                );
                Ok(())
            }
        }
    }

    /// Commit a revocation statement, enforcing V22 quotas and V23 monotonic cutoff rules.
    ///
    /// Returns the existing commit idempotently when the selector is already persistently
    /// revoked or already covered by an equal or newer session cutoff.
    ///
    /// A non-drill operator kill is admitted while the journal has room.
    /// See [`Self::remaining_drill_slots`] for the drill constraint. An automated write is
    /// admitted while the automated pool has a free slot and its tenant is under
    /// [`AuthorityCapacity::per_tenant_automated_cap`].
    ///
    /// What the two caps give: automated writes never take the operator reserve, and no one
    /// tenant takes more than its cap. What they do not give is a slot for every tenant
    /// (known limit I8). The automated pool is one pool. A later session cutoff for the
    /// same selector replaces the earlier per-tenant slot, and a cutoff older than the
    /// longest delegation tree leaves the quota, but the journal file still keeps every
    /// signed record. The authority takes the tenant of a write from its caller.
    /// [`Self::automated_quota_alert`] is true at 80% of the pool or of a tenant cap.
    pub fn kill(&mut self, kill: Kill) -> Result<Record<Kill>> {
        self.commit_entry(kill, false).map(|(record, _)| record)
    }

    fn commit_entry(&mut self, kill: Kill, measure: bool) -> Result<(Record<Kill>, Option<u64>)> {
        kill.validate()?;
        self.journal.require_healthy()?;
        if let Some(&state) = self.revoked.get(&kill.selector) {
            let already_covered = match (state.effective, kill.session_cutoff_unix_ms) {
                // Never downgrade a persistent revocation to a session cutoff or re-emit it.
                (EffectiveKill::Persistent, _) => true,
                (EffectiveKill::SessionCutoff(existing), Some(requested)) => requested <= existing,
                // Strictly advancing cutoff or upgrading to persistent appends a new record.
                (EffectiveKill::SessionCutoff(_), None) => false,
            };
            if already_covered {
                return self
                    .entries
                    .get(state.record_index)
                    .cloned()
                    .map(|record| (record, None))
                    .ok_or_else(|| anyhow::anyhow!("revocation index mismatch"));
            }
        }
        // Only a new entry is held to this: an entry is permanent, and one a
        // consumer cannot read stops that consumer for good. A retry of an
        // entry already in the journal was answered above, so a journal
        // written before this rule keeps answering for what it holds.
        kill.selector.check_readable()?;
        self.check_admission(&kill)?;
        let next_effective = match kill.session_cutoff_unix_ms {
            None => EffectiveKill::Persistent,
            Some(cutoff) => EffectiveKill::SessionCutoff(cutoff),
        };
        let (record, committed_at) = self.journal.append_with_timing(kill, measure)?;
        let record_index = self.entries.len();
        self.revoked.insert(
            record.body.payload.selector.clone(),
            SelectorState {
                effective: next_effective,
                record_index,
            },
        );
        if record.body.payload.origin == KillOrigin::Automated {
            self.automated_written = self.automated_written.saturating_add(1);
        }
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
        let offset = usize::try_from(request.head.sequence)?;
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
pub struct Replica {
    cluster: String,
    entry_key: PublicKey,
    freshness_key: PublicKey,
    head: Head,
    history: Vec<String>,
    budget: JournalBudget,
    revoked: HashMap<Selector, EffectiveKill>,
    last_signed_time: u64,
    accepted: Option<AcceptedHeartbeat>,
    pending_checkpoint: Option<Head>,
    retention: Option<Arc<VersionGuard>>,
    retain_failed: bool,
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
        Self::with_checkpoint_and_budget(
            cluster,
            entry_key,
            freshness_key,
            checkpoint,
            JournalBudget::DEFAULT,
        )
    }

    /// Replay the same signed history under an explicit, finite resource plan.
    pub fn with_checkpoint_and_budget(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        checkpoint: Option<Head>,
        budget: JournalBudget,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        validate_id(cluster)?;
        if let Some(checkpoint) = &checkpoint {
            ensure!(
                checkpoint.is_checkpoint(budget.max_entries),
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
            budget,
            revoked: HashMap::new(),
            last_signed_time: 0,
            accepted: None,
            pending_checkpoint: checkpoint,
            retention: None,
            retain_failed: false,
        })
    }

    /// Check the stream against the node's version file without locking or advancing it.
    ///
    /// # Errors
    /// Returns an error for an invalid cluster, changed stream or invalid retained head.
    pub fn check_stream(cluster: &str, observed: &ObservedVersions) -> Result<()> {
        Self::check_stream_with_budget(cluster, observed, JournalBudget::DEFAULT)
    }

    /// Validate retained stream metadata against the same explicit plan as replay.
    pub fn check_stream_with_budget(
        cluster: &str,
        observed: &ObservedVersions,
        budget: JournalBudget,
    ) -> Result<()> {
        let budget = budget.validate()?;
        validate_id(cluster)?;
        observed.would_accept(
            STREAM,
            "cluster",
            1,
            &tatarus_crypto::sha256(cluster.as_bytes()),
        )?;
        Self::checkpoint(observed.highest(STREAM, "head")?, budget)?;
        Ok(())
    }

    fn checkpoint(
        value: Option<(u64, Sha256Digest)>,
        budget: JournalBudget,
    ) -> Result<Option<Head>> {
        let head = value.map(|(sequence, digest)| Head {
            sequence,
            hash: Some(digest.to_hex()),
        });
        ensure!(
            head.as_ref()
                .is_none_or(|h| h.is_checkpoint(budget.max_entries)),
            "invalid retained head"
        );
        Ok(head)
    }

    /// Replay from zero and withhold freshness until the signed chain reaches the
    /// last head stored with this service's other rollback guards. The disk stores
    /// only digests and sequence numbers. It never supplies selectors or authority.
    ///
    /// # Errors
    /// Returns an error on invalid keys, changed cluster, corrupt or unavailable state.
    pub fn retained(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        versions: Arc<VersionGuard>,
    ) -> Result<Self> {
        Self::retained_with_budget(
            cluster,
            entry_key,
            freshness_key,
            versions,
            JournalBudget::DEFAULT,
        )
    }

    /// Retain monotonic history pins while accepting the explicitly planned history size.
    pub fn retained_with_budget(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        versions: Arc<VersionGuard>,
        budget: JournalBudget,
    ) -> Result<Self> {
        let budget = budget.validate()?;
        let checkpoint = Self::checkpoint(versions.highest(STREAM, "head")?, budget)?;
        let mut replica = Self::with_checkpoint_and_budget(
            cluster,
            entry_key,
            freshness_key,
            checkpoint,
            budget,
        )?;
        versions.accept(
            STREAM,
            "cluster",
            1,
            &tatarus_crypto::sha256(cluster.as_bytes()),
        )?;
        replica.retention = Some(versions);
        Ok(replica)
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
        ensure!(
            canonical(record)?.len() < MAX_RECORD_BYTES,
            "revocation record exceeds reserved entry size"
        );
        ensure!(!self.retain_failed, "revocation checkpoint write failed");
        ensure!(
            self.history.len() < self.budget.max_entries,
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
        // Do not advance the visible head until durable. No disk writes while
        // replaying the prefix. The guard checks the digest on the matching head.
        if let Some(guard) = &self.retention
            && self.pending_checkpoint.is_none()
        {
            let digest = Sha256Digest::from_hex(&record.hash)?;
            // A failed rename or sync has an indeterminate result. Reconnecting
            // to the stream must never restore freshness on the previous head.
            self.retain_failed = true;
            guard.accept(STREAM, "head", next.sequence, &digest)?;
            self.retain_failed = false;
        }
        self.head = next;
        self.history.push(record.hash.clone());
        self.revoked.insert(selector.clone(), next_effective);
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
        ensure!(!self.retain_failed, "revocation checkpoint write failed");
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
        if body.head != self.head {
            // The authority has signed a newer head than this replica replayed, so the held
            // proof no longer shows that the local revocation set is current.
            self.accepted = None;
            bail!("heartbeat head does not match verified replay");
        }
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

    /// Classify the age of the last accepted proof using the local monotonic clock.
    pub fn freshness(&self, now: Instant) -> Freshness {
        let age = self.accepted.as_ref().and_then(|heartbeat| {
            now.checked_duration_since(heartbeat.observed_at)
                .map(|elapsed| heartbeat.initial_age.saturating_add(elapsed))
        });
        Freshness::at_gateway(age)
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
        let listed = self.listed_at(selectors, tree_started_unix_ms)?;
        let freshness = self.freshness(now);
        let tree_predates_heartbeat = self.tree_predates_heartbeat(tree_started_unix_ms, freshness);
        Ok(RevocationView {
            listed,
            freshness,
            tree_predates_heartbeat,
        })
    }

    fn effective_match(effective: EffectiveKill, tree_started_unix_ms: Option<u64>) -> bool {
        match effective {
            EffectiveKill::Persistent => true,
            // V23: fail closed if tree start time is absent, zero, or at/before cutoff.
            EffectiveKill::SessionCutoff(cutoff) => {
                tree_started_unix_ms.is_none_or(|start| start == 0 || start <= cutoff)
            }
        }
    }

    fn listed_at(
        &self,
        selectors: &[Selector],
        tree_started_unix_ms: Option<u64>,
    ) -> Result<bool, Block> {
        if selectors.iter().any(|selector| {
            let direct_revoked = self
                .revoked
                .get(selector)
                .is_some_and(|&eff| Self::effective_match(eff, tree_started_unix_ms));
            let tenant_revoked = self
                .revoked
                .get(&Selector {
                    tenant: selector.tenant.clone(),
                    kind: Kind::Tenant,
                    value: selector.tenant.clone(),
                })
                .is_some_and(|&eff| Self::effective_match(eff, tree_started_unix_ms));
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
        if self.listed_at(selectors, tree_started_unix_ms)? {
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
mod capacity_tests {
    use super::{AuthorityCapacity, EMERGENCY_RESERVE, MAX_ENTRIES, drill_slots};

    #[test]
    fn a_full_legacy_journal_still_fits_thirty_days_of_minute_drills() {
        let capacity = AuthorityCapacity::DEFAULT;
        assert_eq!(capacity.automated_pool_limit(), 8_000);
        assert_eq!(capacity.per_tenant_automated_cap, 1_000);
        assert_eq!(EMERGENCY_RESERVE, 2_000);
        let mut free = MAX_ENTRIES.saturating_sub(10_000);
        for remaining in (1..=43_200).rev() {
            assert_eq!(drill_slots(free, 8_000), remaining);
            free = free.saturating_sub(1);
        }
        assert_eq!(drill_slots(free, 8_000), 0);
        // Spending the automated allowance cannot reopen the drill budget.
        for automated in (0..=8_000).rev() {
            assert_eq!(drill_slots(free, automated), 0);
            if automated > 0 {
                free = free.saturating_sub(1);
            }
        }
        assert_eq!(free, EMERGENCY_RESERVE);
        assert_eq!(drill_slots(0, 8_000), 0);
    }
}
