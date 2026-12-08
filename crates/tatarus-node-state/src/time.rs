//! Authenticated time validation and freshness ladder binding (`RMP-040`).
//!
//! Refuses unauthenticated time sources and clock skew exceeding
//! [`MAX_AUTH_TIME_SKEW`], verifies signed freshness statements against the
//! pinned [`RootKeyClass::Freshness`] root key, and drives
//! [`tatarus_revocation::Freshness`] step-down whenever freshness statements
//! are withheld.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyId, SpiffeId, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::keymanager::{KeyManager, RootKeyClass};
use tatarus_revocation::Freshness;
use tatarus_trust::{TrustRoots, payload_type};

/// Default maximum accepted clock skew between local host clock and authenticated time
/// (`RMP-040`, `CCA-021`), matching `docs/spec/architecture.md` and `tatarus-revocation-state`.
pub const MAX_AUTH_TIME_SKEW: Duration = Duration::from_millis(500);

/// Default maximum monotonic age of an outstanding freshness challenge nonce (`CC-SWARM-019`).
pub const MAX_FRESHNESS_CHALLENGE_AGE: Duration = Duration::from_secs(30);

const MAX_FRESHNESS_BYTES: usize = 4 * 1024;
const FRESHNESS_LIMITS: Limits = Limits::new(MAX_FRESHNESS_BYTES, 6, 64);
const ALLOWED_TIME_SOURCES: [&str; 2] = ["rfc8915-nts", "signed-freshness"];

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
    /// Optional single-use challenge nonce issued by the target node (`CC-SWARM-019`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    /// Optional target node SPIFFE ID binding this statement to one node (`CC-SWARM-019`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node: Option<SpiffeId>,
}

/// Persisted defence-in-depth high-water mark for [`AuthenticatedTimeGuard`] across restarts
/// (`CC-SWARM-019`).
///
/// Restoring a watermark seeds the monotonic rollback floor while leaving the guard in
/// [`Freshness::Unverified`] until a fresh signed statement is verified in the new process.
/// Callers should protect the serialized watermark with integrity and pair it with
/// challenge-bound guards ([`AuthenticatedTimeGuard::new_for_node`]) so disk resets cannot
/// re-enable replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedTimeWatermark {
    /// Deployment cluster identifier.
    pub cluster: String,
    /// Highest verified authority timestamp observed prior to restart.
    pub last_authority_at: Option<UnixMillis>,
    /// Highest verified revocation journal sequence observed prior to restart.
    pub last_revocation_seq: u64,
    /// Highest verified policy bundle version observed prior to restart.
    pub last_bundle_version: u64,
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
    /// Statement failed single-use challenge nonce or target-node audience binding (`CC-SWARM-019`).
    #[error("freshness statement missing or mismatched challenge nonce or target node")]
    ChallengeRequired,
    /// Outstanding freshness challenge nonce exceeded its monotonic validity window (`CC-SWARM-019`).
    #[error("freshness challenge nonce has expired")]
    ChallengeExpired,
    /// Node's applied revocation journal head lags behind the signed freshness statement (`CCA-020`).
    #[error(
        "applied revocation journal head ({applied_seq}) lags behind freshness statement ({required_seq})"
    )]
    JournalBehind {
        /// Sequence number required by the signed freshness statement.
        required_seq: u64,
        /// Sequence number actually applied on the local node.
        applied_seq: u64,
    },
    /// Cryptographic random source failed while minting a freshness challenge nonce.
    #[error("random source failed while minting freshness challenge")]
    Entropy,
}

fn is_valid_challenge_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 128
        && nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Signs a [`FreshnessStatement`] with the deployment's [`RootKeyClass::Freshness`] root key.
///
/// # Errors
/// Fails closed if `time_source` is unauthenticated, `challenge_nonce` is malformed,
/// canonical serialization fails, or the key manager refuses signing.
pub fn sign_freshness_statement(
    manager: &dyn KeyManager,
    caller: &SpiffeId,
    statement: &FreshnessStatement,
) -> Result<Envelope, TimeError> {
    if !ALLOWED_TIME_SOURCES.contains(&statement.time_source.as_str()) {
        return Err(TimeError::UnauthenticatedSource);
    }
    if let Some(nonce) = &statement.challenge_nonce
        && !is_valid_challenge_nonce(nonce)
    {
        return Err(TimeError::InvalidScope);
    }
    let payload = canonical_bytes_of(statement).map_err(|_| TimeError::Canonical)?;
    let pae = dsse::pae(payload_type::FRESHNESS, &payload);
    let key = manager
        .root_public_key(RootKeyClass::Freshness)
        .map_err(|_| TimeError::Signature)?;
    let sig_bytes = manager
        .sign_with_root(RootKeyClass::Freshness, caller, &pae)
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

/// Domain separation tag for signed RFC 8915 NTS time samples (`NTG-SWARM-044`).
pub const NTS_SAMPLE_DOMAIN: &[u8] = b"tatarus.time.nts.sample.v1";

/// Cryptographically signed RFC 8915 NTS authenticated time sample (`NTG-SWARM-044`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedNtsSample {
    /// Deployment cluster identifier.
    pub cluster: String,
    /// Signing NTS server key ID.
    pub server_key_id: KeyId,
    /// Authenticated UTC timestamp produced by the NTS server.
    pub sample_time: UnixMillis,
    /// Signature over domain-separated framed `(cluster, server_key_id, sample_time)`.
    pub signature: Vec<u8>,
}

impl SignedNtsSample {
    fn transcript(cluster: &str, server_key_id: &KeyId, sample_time: UnixMillis) -> Vec<u8> {
        tatarus_crypto::frame_fields(&[
            NTS_SAMPLE_DOMAIN,
            cluster.as_bytes(),
            server_key_id.as_str().as_bytes(),
            &sample_time.0.to_be_bytes(),
        ])
    }

    /// Signs a [`SignedNtsSample`] with an NTS server signing key (`NTG-SWARM-044`).
    ///
    /// # Errors
    /// Returns [`TimeError::Signature`] if signing fails.
    pub fn sign(
        signer: &dyn tatarus_crypto::Signer,
        cluster: impl Into<String>,
        sample_time: UnixMillis,
    ) -> Result<Self, TimeError> {
        let cluster = cluster.into();
        let server_key_id = signer.key_id();
        let transcript = Self::transcript(&cluster, &server_key_id, sample_time);
        let signature = signer.sign(&transcript).map_err(|_| TimeError::Signature)?;
        Ok(Self {
            cluster,
            server_key_id,
            sample_time,
            signature,
        })
    }

    /// Verifies this sample's cryptographic signature against `trusted_key`.
    ///
    /// # Errors
    /// Returns [`TimeError::Signature`] if the key ID mismatches or signature verification fails.
    pub fn verify(&self, trusted_key: &tatarus_crypto::PublicKey) -> Result<(), TimeError> {
        if trusted_key.key_id() != self.server_key_id {
            return Err(TimeError::Signature);
        }
        let transcript = Self::transcript(&self.cluster, &self.server_key_id, self.sample_time);
        trusted_key
            .verify(&transcript, &self.signature)
            .map_err(|_| TimeError::Signature)
    }
}

/// Stateful per-node guard combining authenticated time checks with the
/// [`Freshness`] step-down ladder (`RMP-040`).
#[derive(Debug, Clone)]
pub struct AuthenticatedTimeGuard {
    cluster: String,
    max_skew: Duration,
    target_node: Option<SpiffeId>,
    max_challenge_age: Duration,
    pending_challenge: Option<(String, Instant)>,
    trusted_nts_keys: std::collections::BTreeSet<KeyId>,
    trusted_nts_pubkeys: std::collections::BTreeMap<KeyId, tatarus_crypto::PublicKey>,
    last_authority_at: Option<UnixMillis>,
    last_verified_at: Option<UnixMillis>,
    last_verified_mono: Option<Instant>,
    clock_degraded: bool,
    last_revocation_seq: u64,
    last_bundle_version: u64,
}

impl AuthenticatedTimeGuard {
    /// Creates a new guard for `cluster` starting in [`Freshness::Unverified`].
    ///
    /// For production nodes defending against restart + clock-rollback replay
    /// without trusting local disk, prefer [`Self::new_for_node`] paired with
    /// [`Self::issue_freshness_challenge`].
    #[must_use]
    pub fn new(cluster: impl Into<String>, max_skew: Duration) -> Self {
        Self {
            cluster: cluster.into(),
            max_skew,
            target_node: None,
            max_challenge_age: MAX_FRESHNESS_CHALLENGE_AGE,
            pending_challenge: None,
            trusted_nts_keys: std::collections::BTreeSet::new(),
            trusted_nts_pubkeys: std::collections::BTreeMap::new(),
            last_authority_at: None,
            last_verified_at: None,
            last_verified_mono: None,
            clock_degraded: false,
            last_revocation_seq: 0,
            last_bundle_version: 0,
        }
    }

    /// Creates a node-bound guard requiring every [`FreshnessStatement`] to echo a
    /// live single-use challenge nonce issued by [`Self::issue_freshness_challenge`]
    /// and match `target_node` (`CC-SWARM-019`).
    #[must_use]
    pub fn new_for_node(
        cluster: impl Into<String>,
        max_skew: Duration,
        target_node: SpiffeId,
    ) -> Self {
        Self {
            target_node: Some(target_node),
            ..Self::new(cluster, max_skew)
        }
    }

    /// Configures the monotonic lifetime ceiling for outstanding freshness challenges.
    #[must_use]
    pub const fn with_max_challenge_age(mut self, max_age: Duration) -> Self {
        self.max_challenge_age = max_age;
        self
    }

    /// Seeds monotonic rollback floors from a [`PersistedTimeWatermark`] restored on startup
    /// (`CC-SWARM-019`).
    ///
    /// The guard remains in [`Freshness::Unverified`] until a fresh signed statement is
    /// verified in this process.
    ///
    /// # Errors
    /// Returns [`TimeError::InvalidScope`] if the watermark belongs to a different cluster.
    pub fn with_persisted_watermark(
        mut self,
        watermark: &PersistedTimeWatermark,
    ) -> Result<Self, TimeError> {
        if watermark.cluster != self.cluster {
            return Err(TimeError::InvalidScope);
        }
        self.last_authority_at = match (self.last_authority_at, watermark.last_authority_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.last_revocation_seq = self.last_revocation_seq.max(watermark.last_revocation_seq);
        self.last_bundle_version = self.last_bundle_version.max(watermark.last_bundle_version);
        Ok(self)
    }

    /// Exports the current monotonic rollback floor as a [`PersistedTimeWatermark`]
    /// for defence-in-depth persistence across restarts (`CC-SWARM-019`).
    #[must_use]
    pub fn export_watermark(&self) -> PersistedTimeWatermark {
        let floor = match (self.last_authority_at, self.last_verified_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        PersistedTimeWatermark {
            cluster: self.cluster.clone(),
            last_authority_at: floor,
            last_revocation_seq: self.last_revocation_seq,
            last_bundle_version: self.last_bundle_version,
        }
    }

    /// Mints a fresh 256-bit single-use hex challenge nonce anchored to monotonic time
    /// (`CC-SWARM-019`).
    ///
    /// Calling this replaces any previously unconsumed challenge nonce.
    ///
    /// # Errors
    /// Returns [`TimeError::Entropy`] if the cryptographic random source fails.
    pub fn issue_freshness_challenge(&mut self) -> Result<String, TimeError> {
        self.issue_freshness_challenge_at(Instant::now())
    }

    /// Deterministic test/runtime hook for [`Self::issue_freshness_challenge`] anchored at
    /// monotonic instant `mono_now`.
    ///
    /// # Errors
    /// Returns [`TimeError::Entropy`] if the cryptographic random source fails.
    pub fn issue_freshness_challenge_at(&mut self, mono_now: Instant) -> Result<String, TimeError> {
        let bytes = tatarus_crypto::random::random_array::<32>().map_err(|_| TimeError::Entropy)?;
        let mut nonce = String::with_capacity(64);
        for byte in bytes {
            write!(nonce, "{byte:02x}").map_err(|_| TimeError::Entropy)?;
        }
        self.pending_challenge = Some((nonce.clone(), mono_now));
        Ok(nonce)
    }

    /// Registers a trusted RFC 8915 NTS server key ID (`NTG-SWARM-044`).
    ///
    /// For cryptographic verification of signed NTS samples, prefer
    /// [`Self::register_nts_public_key`] paired with [`Self::accept_verified_nts_sample`].
    pub fn register_nts_key(&mut self, key_id: KeyId) {
        self.trusted_nts_keys.insert(key_id);
    }

    /// Registers a trusted RFC 8915 NTS server public key for cryptographic verification
    /// via [`Self::accept_verified_nts_sample`] (`NTG-SWARM-044`).
    pub fn register_nts_public_key(&mut self, public_key: tatarus_crypto::PublicKey) {
        let key_id = public_key.key_id();
        self.trusted_nts_keys.insert(key_id.clone());
        self.trusted_nts_pubkeys.insert(key_id, public_key);
    }

    /// Cryptographically verifies a [`SignedNtsSample`] against a registered NTS public
    /// key, checks cluster scope, skew, and monotonicity, and advances the guard's
    /// authority time watermark (`NTG-SWARM-044`, `CCA-020`).
    ///
    /// Any authenticated skew or rollback failure marks the local clock degraded so
    /// [`Self::freshness_at`] fails closed to [`Freshness::Unverified`].
    ///
    /// # Errors
    /// Returns [`TimeError::InvalidScope`] on cluster mismatch, [`TimeError::UnauthenticatedSource`]
    /// if the server public key is not registered, [`TimeError::Signature`] on invalid signature,
    /// [`TimeError::ExcessiveSkew`] on clock skew beyond `max_skew`, or [`TimeError::Rollback`]
    /// on non-monotonic timestamps.
    pub fn accept_verified_nts_sample(
        &mut self,
        sample: &SignedNtsSample,
        local_now: UnixMillis,
    ) -> Result<UnixMillis, TimeError> {
        if sample.cluster != self.cluster {
            return Err(TimeError::InvalidScope);
        }
        let Some(pubkey) = self.trusted_nts_pubkeys.get(&sample.server_key_id) else {
            return Err(TimeError::UnauthenticatedSource);
        };
        sample.verify(pubkey)?;
        self.accept_verified_timestamp(sample.sample_time, local_now)
    }

    /// Validates an offered time sample against authentication, skew, and monotonicity rules.
    ///
    /// Refuses [`TimeSourceKind::UnauthenticatedNtp`] and unverified
    /// [`TimeSourceKind::SignedFreshnessStatement`] (callers MUST verify DSSE freshness
    /// statements through [`Self::accept_freshness_statement`] and cryptographically signed
    /// NTS samples through [`Self::accept_verified_nts_sample`], `NTG-SWARM-044`).
    ///
    /// # Errors
    /// Refuses unauthenticated sources, unverified freshness statements, unregistered NTS
    /// keys, excessive skew, or backward time jumps.
    pub fn accept_time_sample(
        &mut self,
        kind: &TimeSourceKind,
        sample_time: UnixMillis,
        local_now: UnixMillis,
    ) -> Result<UnixMillis, TimeError> {
        match kind {
            TimeSourceKind::UnauthenticatedNtp | TimeSourceKind::SignedFreshnessStatement => {
                return Err(TimeError::UnauthenticatedSource);
            }
            TimeSourceKind::AuthenticatedNts { server_key_id } => {
                let trusted = self.trusted_nts_keys.contains(server_key_id);
                let skew = sample_time.abs_diff(local_now);
                if skew > self.max_skew {
                    if trusted {
                        self.clock_degraded = true;
                    }
                    return Err(TimeError::ExcessiveSkew {
                        skew_ms: skew.as_millis(),
                        max_ms: self.max_skew.as_millis(),
                    });
                }
                if !trusted {
                    return Err(TimeError::UnauthenticatedSource);
                }
            }
        }
        self.accept_verified_timestamp(sample_time, local_now)
    }

    fn accept_verified_timestamp(
        &mut self,
        sample_time: UnixMillis,
        local_now: UnixMillis,
    ) -> Result<UnixMillis, TimeError> {
        let skew = sample_time.abs_diff(local_now);
        if skew > self.max_skew {
            self.clock_degraded = true;
            return Err(TimeError::ExcessiveSkew {
                skew_ms: skew.as_millis(),
                max_ms: self.max_skew.as_millis(),
            });
        }
        if self
            .last_authority_at
            .is_some_and(|last| sample_time < last)
            || self.last_verified_at.is_some_and(|last| sample_time < last)
        {
            self.clock_degraded = true;
            return Err(TimeError::Rollback);
        }
        self.last_authority_at = Some(sample_time);
        Ok(sample_time)
    }

    /// Verifies a signed [`FreshnessStatement`] under pinned [`RootKeyClass::Freshness`] roots
    /// and advances the node's authenticated time watermark (`RMP-040`).
    ///
    /// # Errors
    /// Fails closed on bad signature, wrong cluster, unauthenticated `time_source`,
    /// missing/mismatched/expired challenge nonce or target node (`CC-SWARM-019`),
    /// excessive skew, or sequence/bundle/time rollback (`TG-AUD-074`, `CCA-020`).
    pub fn accept_freshness_statement(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        local_now: UnixMillis,
    ) -> Result<FreshnessStatement, TimeError> {
        self.accept_freshness_statement_internal(envelope, roots, local_now, None, Instant::now())
    }

    /// Verifies a signed [`FreshnessStatement`] and confirms the node's locally applied
    /// revocation journal head (`applied_revocation_seq`) has caught up to
    /// `statement.revocation_seq` (`CCA-020`).
    ///
    /// If the node lags behind the signed freshness authority, the guard degrades to
    /// [`Freshness::Unverified`] and returns [`TimeError::JournalBehind`].
    ///
    /// # Errors
    /// As [`Self::accept_freshness_statement`], plus [`TimeError::JournalBehind`] when
    /// `applied_revocation_seq < statement.revocation_seq`.
    pub fn accept_freshness_statement_with_journal_head(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        local_now: UnixMillis,
        applied_revocation_seq: u64,
    ) -> Result<FreshnessStatement, TimeError> {
        self.accept_freshness_statement_internal(
            envelope,
            roots,
            local_now,
            Some(applied_revocation_seq),
            Instant::now(),
        )
    }

    /// Monotonic-clock-injectable entry point for deterministic freshness verification and
    /// challenge expiry checks (`CC-SWARM-019`, `CCA-020`).
    ///
    /// # Errors
    /// As [`Self::accept_freshness_statement_with_journal_head`].
    pub fn accept_freshness_statement_at(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        local_now: UnixMillis,
        applied_revocation_seq: Option<u64>,
        mono_now: Instant,
    ) -> Result<FreshnessStatement, TimeError> {
        self.accept_freshness_statement_internal(
            envelope,
            roots,
            local_now,
            applied_revocation_seq,
            mono_now,
        )
    }

    fn accept_freshness_statement_internal(
        &mut self,
        envelope: &Envelope,
        roots: &TrustRoots,
        local_now: UnixMillis,
        applied_revocation_seq: Option<u64>,
        mono_now: Instant,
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
        if let Some(nonce) = &statement.challenge_nonce
            && !is_valid_challenge_nonce(nonce)
        {
            return Err(TimeError::InvalidScope);
        }
        if !roots
            .roots_for(RootKeyClass::Freshness, statement.authenticated_at)
            .into_iter()
            .any(|root| root.key.key_id() == expected_kid)
        {
            return Err(TimeError::Signature);
        }

        // CC-SWARM-019: verify node audience and single-use challenge nonce before advancing.
        if let Some(expected_node) = &self.target_node
            && statement.target_node.as_ref() != Some(expected_node)
        {
            return Err(TimeError::ChallengeRequired);
        }
        if self.target_node.is_some() || self.pending_challenge.is_some() {
            let Some((expected_nonce, issued_mono)) = &self.pending_challenge else {
                return Err(TimeError::ChallengeRequired);
            };
            let Some(stmt_nonce) = statement.challenge_nonce.as_deref() else {
                return Err(TimeError::ChallengeRequired);
            };
            if !tatarus_crypto::constant_time_eq(stmt_nonce.as_bytes(), expected_nonce.as_bytes()) {
                return Err(TimeError::ChallengeRequired);
            }
            let Some(age) = mono_now.checked_duration_since(*issued_mono) else {
                self.pending_challenge = None;
                self.clock_degraded = true;
                return Err(TimeError::Rollback);
            };
            if age > self.max_challenge_age {
                self.pending_challenge = None;
                return Err(TimeError::ChallengeExpired);
            }
        }

        if statement.revocation_seq < self.last_revocation_seq
            || statement.bundle_version < self.last_bundle_version
        {
            self.clock_degraded = true;
            return Err(TimeError::Rollback);
        }
        if let Some(applied_seq) = applied_revocation_seq
            && applied_seq < statement.revocation_seq
        {
            self.clock_degraded = true;
            return Err(TimeError::JournalBehind {
                required_seq: statement.revocation_seq,
                applied_seq,
            });
        }

        let _ = self.accept_verified_timestamp(statement.authenticated_at, local_now)?;
        let floor = statement.authenticated_at.min(local_now);
        self.last_verified_at = Some(self.last_verified_at.map_or(floor, |prev| prev.max(floor)));
        self.last_verified_mono = Some(mono_now);
        self.clock_degraded = false;
        self.pending_challenge = None;
        self.last_revocation_seq = statement.revocation_seq;
        self.last_bundle_version = statement.bundle_version;
        Ok(statement)
    }

    /// Evaluates the [`Freshness`] ladder at `now`, taking the conservative maximum of
    /// wall-clock age and monotonic [`Instant`] elapsed time (`RMP-040`, `CCA-020`).
    ///
    /// When freshness statements are withheld or the host wall clock is frozen, age
    /// increases monotonically and steps down
    /// `Fresh -> Warning -> Restricted -> SustainedPartition -> Contained`.
    /// Returns [`Freshness::Unverified`] if no statement has ever been verified, if a
    /// verified authority source detected clock skew/rollback/journal lag, or if `now`
    /// moved backwards before the last verified timestamp.
    #[must_use]
    pub fn freshness_at(&self, now: UnixMillis) -> Freshness {
        self.freshness_at_with_monotonic(now, Instant::now())
    }

    /// Deterministic evaluation of [`Self::freshness_at`] using an explicit monotonic
    /// instant `mono_now` (`CCA-020`).
    #[must_use]
    pub fn freshness_at_with_monotonic(&self, now: UnixMillis, mono_now: Instant) -> Freshness {
        if self.clock_degraded {
            return Freshness::Unverified;
        }
        let (Some(last), Some(last_mono)) = (self.last_verified_at, self.last_verified_mono) else {
            return Freshness::Unverified;
        };
        if now < last {
            return Freshness::Unverified;
        }
        let Some(mono_age) = mono_now.checked_duration_since(last_mono) else {
            return Freshness::Unverified;
        };
        let wall_age = now.since(last);
        Freshness::at_gateway(Some(wall_age.max(mono_age)))
    }

    /// Returns `true` when an authenticated time or freshness check has flagged the
    /// local clock as skewed, rolled back, or lagging behind the revocation journal.
    #[must_use]
    pub const fn is_clock_degraded(&self) -> bool {
        self.clock_degraded
    }

    /// Last verified authenticated timestamp, if any.
    #[must_use]
    pub const fn last_verified_at(&self) -> Option<UnixMillis> {
        self.last_verified_at
    }

    /// Monotonic instant captured when the last freshness statement was verified.
    #[must_use]
    pub const fn last_verified_monotonic(&self) -> Option<Instant> {
        self.last_verified_mono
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
