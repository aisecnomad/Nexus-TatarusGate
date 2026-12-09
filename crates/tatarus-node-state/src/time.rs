//! Authenticated time validation and freshness ladder binding (`RMP-040`).
//!
//! Refuses unauthenticated time sources and clock skew exceeding
//! [`MAX_AUTH_TIME_SKEW`], verifies signed freshness statements against the
//! pinned [`RootKeyClass::Freshness`] root key, and drives
//! [`tatarus_revocation::Freshness`] step-down whenever freshness statements
//! are withheld.
//!
//! A freshness statement is a broadcast heartbeat: it names no node and carries
//! no challenge, so a captured statement stays valid proof of its own time. A
//! node therefore records the newest statement time, revocation sequence and
//! bundle version it accepted on stable storage
//! ([`AuthenticatedTimeGuard::with_version_guard`]). After a restart it refuses
//! any statement that is not newer than the recorded time or that carries a
//! lower sequence or bundle version, and any time sample older than the
//! recorded time, whatever its host clock reads (`CC-SWARM-019`).

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyId, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::keymanager::{KeyHandle, RootKeyClass};
use tatarus_crypto::sha256;
use tatarus_revocation::Freshness;
use tatarus_trust::{RollbackError, TrustRoots, VersionGuard, payload_type};

/// Default maximum accepted clock skew between local host clock and authenticated time (`RMP-040`).
///
/// The specification's figure: "a node whose clock differs from the heartbeat
/// by more than 500 ms marks itself stale" (`docs/spec/architecture.md`,
/// "Time is authenticated"), the same bound `tatarus-revocation-state` applies
/// to a signed revocation head (`CCA-021`).
pub const MAX_AUTH_TIME_SKEW: Duration = Duration::from_millis(500);

/// A monotonic clock the guard reads when a statement is accepted and when the
/// ladder is evaluated (`CCA-020`).
///
/// [`AuthenticatedTimeGuard::freshness_at`] ages the ladder by the longer of
/// the caller's wall-clock age and the monotonic time since the last accepted
/// statement, so a host clock held still, or set back by less than the time
/// since that statement, cannot keep a node fresh. The default is
/// [`Instant::now`]; tests replace it with [`MonotonicClock::from_fn`].
#[derive(Clone)]
pub struct MonotonicClock(Arc<dyn Fn() -> Instant + Send + Sync>);

impl MonotonicClock {
    /// The process's monotonic clock, [`Instant::now`].
    #[must_use]
    pub fn system() -> Self {
        Self(Arc::new(Instant::now))
    }

    /// A clock that reads `read`. It must never go backwards.
    #[must_use]
    pub fn from_fn(read: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    fn now(&self) -> Instant {
        (self.0)()
    }
}

impl fmt::Debug for MonotonicClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MonotonicClock")
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::system()
    }
}

const MAX_FRESHNESS_BYTES: usize = 4 * 1024;
const FRESHNESS_LIMITS: Limits = Limits::new(MAX_FRESHNESS_BYTES, 6, 64);
const ALLOWED_TIME_SOURCES: [&str; 2] = ["rfc8915-nts", "signed-freshness"];

/// The [`VersionGuard`] kind under which a node records, per cluster, the
/// `authenticated_at` of the newest freshness statement it accepted, with the
/// statement's payload digest (`CC-SWARM-019`). The scope is the cluster.
pub const FRESHNESS_TIME_KIND: &str = "freshness-authenticated-at";

/// The [`VersionGuard`] kind under which a node records, per cluster, the
/// highest `revocation_seq` of an accepted freshness statement (`CC-SWARM-019`).
pub const FRESHNESS_REVOCATION_SEQ_KIND: &str = "freshness-revocation-seq";

/// The [`VersionGuard`] kind under which a node records, per cluster, the
/// highest `bundle_version` of an accepted freshness statement (`CC-SWARM-019`).
pub const FRESHNESS_BUNDLE_VERSION_KIND: &str = "freshness-bundle-version";

/// The digest recorded with a counter. Many statements carry one sequence or
/// bundle version, so the digest names the counter value, not a statement: the
/// same value always gives the same digest and never conflicts with itself.
fn counter_digest(kind: &str, value: u64) -> tatarus_core::Sha256Digest {
    sha256(format!("{kind}:{value}").as_bytes())
}

fn watermark_error(error: RollbackError) -> TimeError {
    match error {
        RollbackError::Rollback { .. } | RollbackError::ConflictingDigest { .. } => {
            TimeError::Rollback
        }
        RollbackError::InvalidName => TimeError::InvalidScope,
        // A value above `MAX_VERSION` cannot be recorded either, so it is
        // refused like a write that failed.
        RollbackError::VersionOutOfRange
        | RollbackError::TooManyEntries
        | RollbackError::StateCorrupt { .. }
        | RollbackError::Io { .. }
        | RollbackError::Locked
        | RollbackError::InvalidPath
        | RollbackError::Unusable => TimeError::Watermark,
    }
}

/// Classification of a time sample offered to a node (`RMP-040`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeSourceKind {
    /// Unauthenticated NTP or host clock without cryptographic authentication: always refused.
    UnauthenticatedNtp,
    /// RFC 8915 Network Time Security authenticated sample.
    AuthenticatedNts {
        /// Key ID of the NTS cookie/server key that authenticated the sample.
        server_key_id: KeyId,
    },
    /// Signed freshness statement verified under pinned `RootKeyClass::Freshness`.
    SignedFreshnessStatement,
}

/// Signed freshness statement binding authenticated time to the revocation sequence (`RMP-040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshnessStatement {
    /// Deployment cluster identifier.
    pub cluster: String,
    /// Latest durable revocation journal sequence number.
    pub revocation_seq: u64,
    /// Latest policy bundle version.
    pub bundle_version: u64,
    /// Authenticated timestamp emitted by the freshness authority.
    pub authenticated_at: UnixMillis,
    /// Authenticated time source label (`"rfc8915-nts"` or `"signed-freshness"`).
    pub time_source: String,
}

/// Errors returned when evaluating time samples or signed freshness statements.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// An unauthenticated time source was offered (`RMP-040`).
    #[error("unauthenticated time source refused")]
    UnauthenticatedSource,
    /// Clock skew between authenticated time and local host time exceeds the allowed bound (`RMP-040`).
    #[error("authenticated time skew ({skew_ms} ms) exceeds maximum ({max_ms} ms)")]
    ExcessiveSkew {
        /// Measured absolute skew in milliseconds.
        skew_ms: u128,
        /// Configured ceiling in milliseconds.
        max_ms: u128,
    },
    /// Authenticated time or revocation sequence moved backwards.
    #[error("non-monotonic authenticated time or revocation sequence refused")]
    Rollback,
    /// Statement belongs to another cluster or carries an unauthenticated source label.
    #[error("freshness statement scope or time source is invalid")]
    InvalidScope,
    /// Canonical JSON parsing or exact round-trip failed.
    #[error("freshness statement is not canonical JSON")]
    Canonical,
    /// DSSE signature failed under every valid `RootKeyClass::Freshness` root key.
    #[error("freshness statement signature failed under pinned Freshness roots")]
    Signature,
    /// The durable watermark could not be read or recorded, so nothing it
    /// would have protected is accepted (`CC-SWARM-019`).
    #[error("the freshness watermark could not be read or recorded on stable storage")]
    Watermark,
}

/// Signs a [`FreshnessStatement`] with the deployment's [`RootKeyClass::Freshness`] root key.
///
/// `keys` is the freshness workload's handle, bound once where the process is assembled
/// ([`KeyHandle::bind`]); the key manager checks that workload against its access policy, and
/// nothing here names a caller.
///
/// # Errors
/// Fails closed if `time_source` is unauthenticated, canonical serialization fails,
/// or the key manager refuses signing.
pub fn sign_freshness_statement(
    keys: &KeyHandle,
    statement: &FreshnessStatement,
) -> Result<Envelope, TimeError> {
    if !ALLOWED_TIME_SOURCES.contains(&statement.time_source.as_str()) {
        return Err(TimeError::UnauthenticatedSource);
    }
    let payload = canonical_bytes_of(statement).map_err(|_| TimeError::Canonical)?;
    let pae = dsse::pae(payload_type::FRESHNESS, &payload);
    let key = keys
        .root_public_key(RootKeyClass::Freshness)
        .map_err(|_| TimeError::Signature)?;
    let sig_bytes = keys
        .sign_with_root(RootKeyClass::Freshness, &pae)
        .map_err(|_| TimeError::Signature)?;
    Ok(Envelope {
        payload_type: payload_type::FRESHNESS.to_owned(),
        payload,
        signatures: vec![dsse::EnvelopeSignature {
            keyid: key.key_id(),
            sig: sig_bytes,
        }],
    })
}

/// Stateful per-node guard combining authenticated time checks with the
/// [`Freshness`] step-down ladder (`RMP-040`).
#[derive(Debug, Clone)]
pub struct AuthenticatedTimeGuard {
    cluster: String,
    max_skew: Duration,
    trusted_nts_keys: std::collections::BTreeSet<KeyId>,
    last_authority_at: Option<UnixMillis>,
    last_verified_at: Option<UnixMillis>,
    last_revocation_seq: u64,
    last_bundle_version: u64,
    /// The newest statement time recorded on stable storage before this guard
    /// started. No statement at or before it is accepted, and no time sample
    /// before it.
    floor: Option<UnixMillis>,
    versions: Option<Arc<VersionGuard>>,
    clock: MonotonicClock,
    /// When the statement behind `last_verified_at` was accepted, on `clock`.
    verified_mono: Option<Instant>,
    /// An authenticated source newer than any accepted refuted the local clock
    /// by more than `max_skew`. Cleared by the next accepted statement.
    clock_stale: bool,
}

impl AuthenticatedTimeGuard {
    /// Creates a new guard for `cluster` starting in [`Freshness::Unverified`].
    ///
    /// Its watermark lives in memory only, so after a restart it accepts a
    /// captured older statement if the host clock is set back to that
    /// statement's time. A node uses [`Self::with_version_guard`]. This one
    /// suits a guard whose state need not survive a restart, such as a test's.
    #[must_use]
    pub fn new(cluster: impl Into<String>, max_skew: Duration) -> Self {
        Self {
            cluster: cluster.into(),
            max_skew,
            trusted_nts_keys: std::collections::BTreeSet::new(),
            last_authority_at: None,
            last_verified_at: None,
            last_revocation_seq: 0,
            last_bundle_version: 0,
            floor: None,
            versions: None,
            clock: MonotonicClock::system(),
            verified_mono: None,
            clock_stale: false,
        }
    }

    /// Replaces the monotonic clock the guard ages its ladder by
    /// ([`MonotonicClock::system`] by default). Set it before the guard is
    /// used.
    #[must_use]
    pub fn with_monotonic_clock(mut self, clock: MonotonicClock) -> Self {
        self.clock = clock;
        self
    }

    /// Creates a guard for `cluster` whose watermark survives a restart
    /// (`RMP-040`, `CC-SWARM-019`).
    ///
    /// Before the guard acts on a statement it records the statement's
    /// `authenticated_at` ([`FRESHNESS_TIME_KIND`]), `revocation_seq`
    /// ([`FRESHNESS_REVOCATION_SEQ_KIND`]) and `bundle_version`
    /// ([`FRESHNESS_BUNDLE_VERSION_KIND`]) in `versions`, scoped to the
    /// cluster. A new guard reads them back. It then refuses a statement that
    /// is not newer than the recorded time, so not even the last statement
    /// accepted before the restart is taken again, and one that carries a lower
    /// sequence or bundle version. It also refuses a time sample older than
    /// the recorded time. The guard still starts in [`Freshness::Unverified`]:
    /// a recorded time proves only what the node saw before, not how current it
    /// is now.
    ///
    /// `versions` should be the node's own state file on storage that survives
    /// a restart and only the node's user can write, and one guard per cluster
    /// should use it.
    ///
    /// # Errors
    /// [`TimeError::InvalidScope`] when `cluster` is not a name the version
    /// guard can record (1 to 128 characters of `[A-Za-z0-9._:/-]`), and
    /// [`TimeError::Watermark`] when the recorded state cannot be read.
    pub fn with_version_guard(
        cluster: impl Into<String>,
        max_skew: Duration,
        versions: Arc<VersionGuard>,
    ) -> Result<Self, TimeError> {
        let mut guard = Self::new(cluster, max_skew);
        let recorded = |kind| {
            versions
                .highest(kind, &guard.cluster)
                .map(|entry| entry.map(|(value, _digest)| value))
                .map_err(watermark_error)
        };
        let floor = recorded(FRESHNESS_TIME_KIND)?
            .map(|at| i64::try_from(at).map(UnixMillis))
            .transpose()
            .map_err(|_| TimeError::Watermark)?;
        let revocation_seq = recorded(FRESHNESS_REVOCATION_SEQ_KIND)?.unwrap_or(0);
        let bundle_version = recorded(FRESHNESS_BUNDLE_VERSION_KIND)?.unwrap_or(0);
        guard.floor = floor;
        guard.last_revocation_seq = revocation_seq;
        guard.last_bundle_version = bundle_version;
        guard.versions = Some(versions);
        Ok(guard)
    }

    /// Registers a trusted RFC 8915 NTS server key ID (`NTG-SWARM-044`).
    pub fn register_nts_key(&mut self, key_id: KeyId) {
        self.trusted_nts_keys.insert(key_id);
    }

    /// Validates an offered time sample against authentication, skew, and monotonicity rules.
    ///
    /// A signed freshness statement's time enters only through
    /// [`Self::accept_freshness_statement`], which verifies it. Offered here
    /// as a bare time labelled [`TimeSourceKind::SignedFreshnessStatement`],
    /// it is only the caller's word, and is refused: otherwise a mislabelled
    /// sample could mark the node stale, or count as authority contact that
    /// keeps a real heartbeat from marking it.
    ///
    /// # Errors
    /// Refuses unauthenticated sources, unregistered NTS keys, a bare sample
    /// labelled as a signed statement, excessive skew, or backward time jumps.
    pub fn accept_time_sample(
        &mut self,
        kind: &TimeSourceKind,
        sample_time: UnixMillis,
        local_now: UnixMillis,
    ) -> Result<UnixMillis, TimeError> {
        let authenticated = match kind {
            TimeSourceKind::UnauthenticatedNtp => false,
            TimeSourceKind::AuthenticatedNts { server_key_id } => {
                self.trusted_nts_keys.contains(server_key_id)
            }
            TimeSourceKind::SignedFreshnessStatement => {
                return Err(TimeError::UnauthenticatedSource);
            }
        };
        self.check_time_sample(kind, sample_time, local_now)
            .inspect_err(|error| self.note_refuted_clock(error, authenticated, sample_time))?;
        self.last_authority_at = Some(sample_time);
        Ok(sample_time)
    }

    /// The spec's "a node whose clock differs from the heartbeat by more than
    /// 500 ms marks itself stale" (`CCA-020`). Only an authenticated time newer
    /// than every one the guard accepted counts: a replayed older statement
    /// would always disagree with a correct clock.
    ///
    /// A sample from a registered NTS server counts as authority contact
    /// here. A heartbeat older than it that disagrees with the host clock is
    /// refused without marking the node stale, so a heartbeat delayed in
    /// transit does not degrade a node whose clock is right. The cost: a host
    /// clock and a trusted NTS server that are wrong together keep the mark
    /// unset. The ladder still ages on the monotonic clock from the last
    /// accepted heartbeat, so the node steps down all the same.
    fn note_refuted_clock(&mut self, error: &TimeError, authenticated: bool, at: UnixMillis) {
        let newest = [self.last_authority_at, self.last_verified_at, self.floor]
            .into_iter()
            .flatten()
            .max();
        if authenticated
            && matches!(error, TimeError::ExcessiveSkew { .. })
            && newest.is_none_or(|newest| at > newest)
        {
            self.clock_stale = true;
        }
    }

    fn check_time_sample(
        &self,
        kind: &TimeSourceKind,
        sample_time: UnixMillis,
        local_now: UnixMillis,
    ) -> Result<(), TimeError> {
        if matches!(kind, TimeSourceKind::UnauthenticatedNtp) {
            return Err(TimeError::UnauthenticatedSource);
        }
        let skew = sample_time.abs_diff(local_now);
        if skew > self.max_skew {
            return Err(TimeError::ExcessiveSkew {
                skew_ms: skew.as_millis(),
                max_ms: self.max_skew.as_millis(),
            });
        }
        if let TimeSourceKind::AuthenticatedNts { server_key_id } = kind
            && !self.trusted_nts_keys.contains(server_key_id)
        {
            return Err(TimeError::UnauthenticatedSource);
        }
        if self
            .last_authority_at
            .is_some_and(|last| sample_time < last)
            || self.last_verified_at.is_some_and(|last| sample_time < last)
            || self.floor.is_some_and(|floor| sample_time < floor)
        {
            return Err(TimeError::Rollback);
        }
        Ok(())
    }

    /// Verifies a signed [`FreshnessStatement`] under pinned [`RootKeyClass::Freshness`] roots
    /// and advances the node's authenticated time watermark (`RMP-040`).
    ///
    /// Only a statement newer than every authenticated time the node already
    /// holds restarts the monotonic age and clears a refuted clock. Presenting
    /// that same newest statement again returns it unchanged and moves
    /// nothing, because a heartbeat carries no nonce and can be replayed
    /// (`CCA-020`).
    ///
    /// # Errors
    /// Fails closed on bad signature, wrong cluster, unauthenticated `time_source`,
    /// excessive skew, or sequence/bundle/time rollback (`TG-AUD-074`). With a
    /// durable watermark ([`Self::with_version_guard`]) it also refuses, with
    /// [`TimeError::Rollback`], a statement that is not newer than the time
    /// recorded before this guard started, a lower recorded sequence or bundle
    /// version, and a different statement for an instant already recorded. It
    /// fails closed with [`TimeError::Watermark`] when the statement cannot be
    /// recorded, and acts on nothing it did not record (`CC-SWARM-019`).
    pub fn accept_freshness_statement(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        local_now: UnixMillis,
    ) -> Result<FreshnessStatement, TimeError> {
        if envelope.payload_type != payload_type::FRESHNESS || envelope.signatures.len() != 1 {
            return Err(TimeError::Signature);
        }
        let sig = envelope.signatures.first().ok_or(TimeError::Signature)?;
        let matching_root = roots
            .roots_for(RootKeyClass::Freshness, local_now)
            .into_iter()
            .find(|root| root.key.key_id() == sig.keyid)
            .ok_or(TimeError::Signature)?;
        let expected_kid = matching_root.key.key_id();
        let expected_pk = matching_root.key.clone();
        dsse::verify(
            envelope,
            &|kid| (kid == &expected_kid).then(|| expected_pk.clone()),
            MAX_FRESHNESS_BYTES,
        )
        .map_err(|_| TimeError::Signature)?;

        let statement: FreshnessStatement =
            parse_as(&envelope.payload, &FRESHNESS_LIMITS).map_err(|_| TimeError::Canonical)?;
        let roundtrip = canonical_bytes_of(&statement).map_err(|_| TimeError::Canonical)?;
        if roundtrip != envelope.payload {
            return Err(TimeError::Canonical);
        }
        if statement.cluster != self.cluster {
            return Err(TimeError::InvalidScope);
        }
        if !ALLOWED_TIME_SOURCES.contains(&statement.time_source.as_str()) {
            return Err(TimeError::UnauthenticatedSource);
        }
        if !roots
            .roots_for(RootKeyClass::Freshness, statement.authenticated_at)
            .into_iter()
            .any(|root| root.key.key_id() == expected_kid)
        {
            return Err(TimeError::Signature);
        }
        if statement.revocation_seq < self.last_revocation_seq
            || statement.bundle_version < self.last_bundle_version
        {
            return Err(TimeError::Rollback);
        }
        // The newest statement recorded before a restart is refused too: the
        // node has no way to tell its redelivery from a replay.
        if self
            .floor
            .is_some_and(|floor| statement.authenticated_at <= floor)
        {
            return Err(TimeError::Rollback);
        }
        self.check_time_sample(
            &TimeSourceKind::SignedFreshnessStatement,
            statement.authenticated_at,
            local_now,
        )
        .inspect_err(|error| self.note_refuted_clock(error, true, statement.authenticated_at))?;
        // A statement is fresh contact with the authority only if it is newer
        // than every time the node already holds. A heartbeat carries no
        // nonce, so the newest one accepted can be captured and replayed at
        // will. Re-presenting it is a reload: it must not restart the
        // monotonic age or clear a refuted clock (`CCA-020`).
        let advances = [self.last_authority_at, self.last_verified_at]
            .into_iter()
            .flatten()
            .all(|held| statement.authenticated_at > held);
        if let Some(versions) = &self.versions {
            self.record(versions, &statement, &envelope.payload)?;
        }
        if !advances {
            return Ok(statement);
        }
        self.last_authority_at = Some(statement.authenticated_at);
        let floor = statement.authenticated_at.min(local_now);
        self.last_verified_at = Some(self.last_verified_at.map_or(floor, |prev| prev.max(floor)));
        self.verified_mono = Some(self.clock.now());
        self.clock_stale = false;
        self.last_revocation_seq = statement.revocation_seq;
        self.last_bundle_version = statement.bundle_version;
        Ok(statement)
    }

    /// Records the statement on stable storage before anything acts on it: a
    /// statement that is not durable must not move the ladder.
    ///
    /// The recorded time is checked first, so a statement older than it, or a
    /// different statement for the same instant, records nothing. The counters
    /// are recorded next and the time last. A failure part-way leaves counters
    /// at most the statement's own and no recorded time, so the same statement
    /// is still accepted later.
    fn record(
        &self,
        versions: &VersionGuard,
        statement: &FreshnessStatement,
        payload: &[u8],
    ) -> Result<(), TimeError> {
        // Every recorded time is at or after the epoch, so a time before it is
        // older than any watermark.
        let at = u64::try_from(statement.authenticated_at.0).map_err(|_| TimeError::Rollback)?;
        let digest = sha256(payload);
        if let Some((recorded, recorded_digest)) = versions
            .highest(FRESHNESS_TIME_KIND, &self.cluster)
            .map_err(watermark_error)?
            && (at < recorded || (at == recorded && recorded_digest != digest))
        {
            return Err(TimeError::Rollback);
        }
        for (kind, value) in [
            (FRESHNESS_REVOCATION_SEQ_KIND, statement.revocation_seq),
            (FRESHNESS_BUNDLE_VERSION_KIND, statement.bundle_version),
        ] {
            versions
                .accept(kind, &self.cluster, value, &counter_digest(kind, value))
                .map_err(watermark_error)?;
        }
        versions
            .accept(FRESHNESS_TIME_KIND, &self.cluster, at, &digest)
            .map_err(watermark_error)?;
        Ok(())
    }

    /// Evaluates the [`Freshness`] ladder at `now`.
    ///
    /// When freshness statements are withheld, age increases and steps down
    /// `Fresh -> Warning -> Restricted -> SustainedPartition -> Contained`.
    /// If no freshness statement has ever been verified, or if `now` moves
    /// backwards before the last verified timestamp, returns [`Freshness::Unverified`].
    ///
    /// The age is the longer of `now` minus the last verified time and the
    /// time since that statement was accepted on the guard's
    /// [`MonotonicClock`], so a wall clock held still keeps ageing. After an
    /// authenticated source refuted the local clock, the node is stale: no
    /// better than [`Freshness::Restricted`] until a statement is accepted
    /// (`CCA-020`).
    #[must_use]
    pub fn freshness_at(&self, now: UnixMillis) -> Freshness {
        let Some(last) = self.last_verified_at else {
            return Freshness::Unverified;
        };
        if now < last {
            return Freshness::Unverified;
        }
        let monotonic = self.verified_mono.map_or(Duration::ZERO, |accepted| {
            self.clock.now().saturating_duration_since(accepted)
        });
        let ladder = Freshness::at_gateway(Some(now.since(last).max(monotonic)));
        match ladder {
            Freshness::Fresh | Freshness::Warning if self.clock_stale => Freshness::Restricted,
            Freshness::Fresh
            | Freshness::Warning
            | Freshness::Restricted
            | Freshness::SustainedPartition
            | Freshness::Contained
            | Freshness::Unverified => ladder,
        }
    }

    /// Whether an authenticated time source newer than any the guard accepted
    /// refuted the local clock by more than the skew bound since the last
    /// accepted statement (`CCA-020`).
    #[must_use]
    pub const fn clock_stale(&self) -> bool {
        self.clock_stale
    }

    /// Last verified authenticated timestamp, if any.
    #[must_use]
    pub const fn last_verified_at(&self) -> Option<UnixMillis> {
        self.last_verified_at
    }

    /// Last verified revocation sequence number.
    #[must_use]
    pub const fn last_revocation_seq(&self) -> u64 {
        self.last_revocation_seq
    }

    /// Last verified policy bundle version (`TG-AUD-074`).
    #[must_use]
    pub const fn last_bundle_version(&self) -> u64 {
        self.last_bundle_version
    }
}
