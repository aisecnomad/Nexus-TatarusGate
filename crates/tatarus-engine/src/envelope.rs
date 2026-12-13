//! Immutable operation envelopes and unforgeable dispatch (`#239`, `#244`, `#245`, `P1`, `RC-5`).
//!
//! Previously, `EngineAllowed` exposed its `permit` and `decision_input` as
//! separate public fields and `tatarus_pep::Target` carried no destination
//! audience. A careless adapter could inspect `permit`, forget `covers()`,
//! reuse a permit, or forward a different payload or destination than the one
//! authorized.
//!
//! This module closes that gap at the type level and on the wire:
//!
//! 1. [`OperationEnvelope`] binds `operation_id`, `payload_digest` (SHA-256 of
//!    the exact bytes to send), canonical `audience`, `principal`, `backend`,
//!    `tool`, `input_digest`, `floor_version`, `team_versions`,
//!    `registry_version`, `expires_at`, optional `approval_digest` (`#245`),
//!    and optional `expected_preview_digest` (`#245`) into one immutable
//!    canonical structure with a domain-separated `envelope_digest`.
//! 2. [`AuthorizedDispatch`] is an opaque, single-use, non-`Clone` handle
//!    constructed only by redeeming a `Permit` against the active
//!    [`PolicyStore`] (`P1`). Its single dispatch entry point
//!    [`AuthorizedDispatch::consume_for_send`] checks expiry and payload
//!    digest integrity and hands the transport closure the exact authorized
//!    bytes and [`OperationEnvelope`]—with no second body or destination
//!    parameter.
//! 3. [`VerifiedOperationEnvelope`] and [`OperationEnvelopeReplayCache`] let a
//!    connector independently verify a DSSE-signed [`OperationEnvelope`]
//!    against its own audience, the exact HTTP request body bytes, current
//!    time, and single-use replay protection rather than trusting proxy
//!    assertions (`#244`).

use std::collections::BTreeMap;

use tatarus_canon::{Limits as CanonLimits, Number, Object, Value};
use tatarus_core::{
    BackendName, KeyId, Namespace, OperationId, ResourceUri, Sha256Digest, SpiffeId, ToolName,
    UnixMillis,
};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{PublicKey, Signer, sha256};
use tatarus_pep::{Reservation, Target};
use tatarus_policy::{Authorized, BundleVersion, PermitRedemptionError, PolicyStore};

use crate::engine::EngineAllowed;

/// DSSE payload type for a signed immutable [`OperationEnvelope`] (`#244`).
pub const OPERATION_ENVELOPE_PAYLOAD_TYPE: &str =
    "application/vnd.tatarus.operation-envelope.v1+json";

/// Domain separation prefix for [`OperationEnvelope::envelope_digest`].
const ENVELOPE_DIGEST_DOMAIN: &[u8] = b"tatarus.operation-envelope.v1\0";

/// Maximum entries retained in [`OperationEnvelopeReplayCache`].
pub const MAX_ENVELOPE_REPLAY_ENTRIES: usize = 65_536;

/// Errors building, signing, verifying, or consuming an [`OperationEnvelope`]
/// or [`AuthorizedDispatch`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// Permit redemption against the input or active policy store failed (`P1`).
    #[error("permit redemption failed: {0}")]
    PermitRedemption(#[from] PermitRedemptionError),
    /// Envelope fields failed validation or canonical serialization.
    #[error("invalid operation envelope: {0}")]
    Invalid(&'static str),
    /// DSSE signing or signature verification failed.
    #[error("operation envelope signature verification failed")]
    Signature,
    /// The envelope has expired at the check timestamp.
    #[error("operation envelope has expired")]
    Expired,
    /// The actual payload bytes do not match `payload_digest`.
    #[error("payload digest does not match operation envelope")]
    PayloadDigestMismatch,
    /// The target audience does not match `audience`.
    #[error("audience does not match operation envelope")]
    AudienceMismatch,
    /// The embedded `envelope_digest` does not match the canonical fields.
    #[error("operation envelope integrity digest mismatch")]
    DigestMismatch,
    /// The envelope was already consumed (replay detected).
    #[error("operation envelope already consumed")]
    Replayed,
    /// Replay cache is full with unexpired entries (fail closed).
    #[error("operation envelope replay cache exhausted")]
    ReplayCacheFull,
}

/// Parameters supplied by the gateway when sealing an [`EngineAllowed`] into
/// an immutable [`AuthorizedDispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchSeal {
    /// Hard expiry timestamp for this authorized dispatch.
    pub expires_at: UnixMillis,
    /// Optional commit-time approval digest `H` (`#245`).
    pub approval_digest: Option<Sha256Digest>,
    /// Optional expected resource preview digest for optimistic concurrency (`#245`).
    pub expected_preview_digest: Option<Sha256Digest>,
}

/// Immutable operation envelope binding authorization metadata, exact payload
/// digest, destination audience, policy/registry versions, expiry, and
/// commit-time approval/preview evidence (`#239`, `#244`, `#245`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationEnvelope {
    operation_id: OperationId,
    payload_digest: Sha256Digest,
    audience: ResourceUri,
    principal: SpiffeId,
    backend: BackendName,
    tool: ToolName,
    input_digest: Sha256Digest,
    floor_version: BundleVersion,
    team_versions: Vec<(Namespace, BundleVersion)>,
    registry_version: u64,
    expires_at: UnixMillis,
    approval_digest: Option<Sha256Digest>,
    expected_preview_digest: Option<Sha256Digest>,
    envelope_digest: Sha256Digest,
}

impl OperationEnvelope {
    /// Operation identifier bound to this envelope.
    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    /// SHA-256 digest of the exact authorized payload bytes.
    #[must_use]
    pub const fn payload_digest(&self) -> Sha256Digest {
        self.payload_digest
    }

    /// Canonical target backend audience URI (`aud`).
    #[must_use]
    pub const fn audience(&self) -> &ResourceUri {
        &self.audience
    }

    /// Principal authorized by policy.
    #[must_use]
    pub const fn principal(&self) -> &SpiffeId {
        &self.principal
    }

    /// Backend authorized by policy.
    #[must_use]
    pub const fn backend(&self) -> &BackendName {
        &self.backend
    }

    /// Tool authorized by policy.
    #[must_use]
    pub const fn tool(&self) -> &ToolName {
        &self.tool
    }

    /// Canonical `DecisionInput` digest covered by the redeemed permit.
    #[must_use]
    pub const fn input_digest(&self) -> Sha256Digest {
        self.input_digest
    }

    /// Platform floor version evaluated for this operation.
    #[must_use]
    pub const fn floor_version(&self) -> BundleVersion {
        self.floor_version
    }

    /// Team policy bundle versions evaluated for this operation.
    #[must_use]
    pub fn team_versions(&self) -> &[(Namespace, BundleVersion)] {
        &self.team_versions
    }

    /// Registry version under which the route and tool were resolved.
    #[must_use]
    pub const fn registry_version(&self) -> u64 {
        self.registry_version
    }

    /// Hard expiry timestamp (`now < expires_at`).
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Optional commit-time human approval digest `H` (`#245`).
    #[must_use]
    pub const fn approval_digest(&self) -> Option<Sha256Digest> {
        self.approval_digest
    }

    /// Optional optimistic-concurrency preview digest verified at commit time (`#245`).
    #[must_use]
    pub const fn expected_preview_digest(&self) -> Option<Sha256Digest> {
        self.expected_preview_digest
    }

    /// Domain-separated SHA-256 digest committing to every field of this envelope.
    #[must_use]
    pub const fn envelope_digest(&self) -> Sha256Digest {
        self.envelope_digest
    }

    fn canonical_fields_object(&self) -> Result<Object, EnvelopeError> {
        let mut obj = Object::new();
        obj.insert(
            "operation_id".to_owned(),
            Value::String(self.operation_id.as_str().to_owned()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "payload_digest".to_owned(),
            Value::String(self.payload_digest.to_hex()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "audience".to_owned(),
            Value::String(self.audience.as_str().to_owned()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "principal".to_owned(),
            Value::String(self.principal.as_str().to_owned()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "backend".to_owned(),
            Value::String(self.backend.as_str().to_owned()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "tool".to_owned(),
            Value::String(self.tool.as_str().to_owned()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "input_digest".to_owned(),
            Value::String(self.input_digest.to_hex()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "floor_version".to_owned(),
            Value::Number(u64_to_canon(self.floor_version.0)?),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        let mut teams = Vec::with_capacity(self.team_versions.len());
        for (ns, ver) in &self.team_versions {
            let mut pair = Object::new();
            pair.insert(
                "namespace".to_owned(),
                Value::String(ns.as_str().to_owned()),
            )
            .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
            pair.insert("version".to_owned(), Value::Number(u64_to_canon(ver.0)?))
                .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
            teams.push(Value::Object(pair));
        }
        obj.insert("team_versions".to_owned(), Value::Array(teams))
            .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "registry_version".to_owned(),
            Value::Number(u64_to_canon(self.registry_version)?),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        obj.insert(
            "expires_at".to_owned(),
            Value::Number(
                Number::from_i64(self.expires_at.as_millis())
                    .map_err(|_| EnvelopeError::Invalid("expires_at"))?,
            ),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        if let Some(d) = self.approval_digest {
            obj.insert("approval_digest".to_owned(), Value::String(d.to_hex()))
                .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        }
        if let Some(d) = self.expected_preview_digest {
            obj.insert(
                "expected_preview_digest".to_owned(),
                Value::String(d.to_hex()),
            )
            .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        }
        Ok(obj)
    }

    fn compute_digest(&self) -> Result<Sha256Digest, EnvelopeError> {
        let fields = self.canonical_fields_object()?;
        let body = tatarus_canon::to_canonical_bytes(&Value::Object(fields));
        let mut preimage =
            Vec::with_capacity(ENVELOPE_DIGEST_DOMAIN.len().saturating_add(body.len()));
        preimage.extend_from_slice(ENVELOPE_DIGEST_DOMAIN);
        preimage.extend_from_slice(&body);
        Ok(sha256(&preimage))
    }

    /// Encodes the full envelope (including `envelope_digest`) as RFC 8785 canonical JSON.
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if encoding fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let mut obj = self.canonical_fields_object()?;
        obj.insert(
            "envelope_digest".to_owned(),
            Value::String(self.envelope_digest.to_hex()),
        )
        .map_err(|_| EnvelopeError::Invalid("duplicate key"))?;
        Ok(tatarus_canon::to_canonical_bytes(&Value::Object(obj)))
    }

    /// Verifies that `envelope_digest` matches the recomputed canonical digest.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::DigestMismatch`] on any mismatch.
    pub fn verify_integrity(&self) -> Result<(), EnvelopeError> {
        let expected = self.compute_digest()?;
        if expected != self.envelope_digest {
            return Err(EnvelopeError::DigestMismatch);
        }
        Ok(())
    }

    /// Signs this immutable envelope inside a DSSE envelope so a downstream
    /// connector can independently verify authorization without trusting proxy
    /// assertions (`#244`).
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if integrity, encoding, or signing fails.
    pub fn sign(&self, signer: &dyn Signer) -> Result<Envelope, EnvelopeError> {
        self.verify_integrity()?;
        let payload = self.canonical_bytes()?;
        dsse::sign(OPERATION_ENVELOPE_PAYLOAD_TYPE, &payload, &[signer])
            .map_err(|_| EnvelopeError::Signature)
    }

    fn from_canonical_value(value: &Value) -> Result<Self, EnvelopeError> {
        let Value::Object(obj) = value else {
            return Err(EnvelopeError::Invalid("envelope must be an object"));
        };
        let operation_id = OperationId::parse(req_str(obj, "operation_id")?)
            .map_err(|_| EnvelopeError::Invalid("operation_id"))?;
        let payload_digest = req_digest(obj, "payload_digest")?;
        let audience = ResourceUri::parse(req_str(obj, "audience")?)
            .map_err(|_| EnvelopeError::Invalid("audience"))?;
        let principal = SpiffeId::parse(req_str(obj, "principal")?)
            .map_err(|_| EnvelopeError::Invalid("principal"))?;
        let backend = BackendName::parse(req_str(obj, "backend")?)
            .map_err(|_| EnvelopeError::Invalid("backend"))?;
        let tool =
            ToolName::parse(req_str(obj, "tool")?).map_err(|_| EnvelopeError::Invalid("tool"))?;
        let input_digest = req_digest(obj, "input_digest")?;
        let floor_version = BundleVersion(req_u64(obj, "floor_version")?);
        let Value::Array(team_items) = obj
            .get("team_versions")
            .ok_or(EnvelopeError::Invalid("team_versions"))?
        else {
            return Err(EnvelopeError::Invalid("team_versions"));
        };
        let mut team_versions = Vec::with_capacity(team_items.len());
        for item in team_items {
            let Value::Object(pair) = item else {
                return Err(EnvelopeError::Invalid("team_versions item"));
            };
            let ns = Namespace::parse(req_str(pair, "namespace")?)
                .map_err(|_| EnvelopeError::Invalid("team namespace"))?;
            let ver = BundleVersion(req_u64(pair, "version")?);
            team_versions.push((ns, ver));
        }
        let registry_version = req_u64(obj, "registry_version")?;
        let expires_at = UnixMillis(req_i64(obj, "expires_at")?);
        let approval_digest = opt_digest(obj, "approval_digest")?;
        let expected_preview_digest = opt_digest(obj, "expected_preview_digest")?;
        let envelope_digest = req_digest(obj, "envelope_digest")?;

        let env = Self {
            operation_id,
            payload_digest,
            audience,
            principal,
            backend,
            tool,
            input_digest,
            floor_version,
            team_versions,
            registry_version,
            expires_at,
            approval_digest,
            expected_preview_digest,
            envelope_digest,
        };
        env.verify_integrity()?;
        Ok(env)
    }
}

fn u64_to_canon(value: u64) -> Result<Number, EnvelopeError> {
    let signed =
        i64::try_from(value).map_err(|_| EnvelopeError::Invalid("integer out of range"))?;
    Number::from_i64(signed).map_err(|_| EnvelopeError::Invalid("integer not canonical"))
}

fn req_str<'a>(obj: &'a Object, key: &str) -> Result<&'a str, EnvelopeError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(EnvelopeError::Invalid("missing string field"))
}

fn req_i64(obj: &Object, key: &str) -> Result<i64, EnvelopeError> {
    obj.get(key)
        .and_then(Value::as_number)
        .and_then(Number::as_i64)
        .ok_or(EnvelopeError::Invalid("missing integer field"))
}

fn req_u64(obj: &Object, key: &str) -> Result<u64, EnvelopeError> {
    let v = req_i64(obj, key)?;
    u64::try_from(v).map_err(|_| EnvelopeError::Invalid("negative unsigned field"))
}

fn req_digest(obj: &Object, key: &str) -> Result<Sha256Digest, EnvelopeError> {
    Sha256Digest::from_hex(req_str(obj, key)?).map_err(|_| EnvelopeError::Invalid("invalid digest"))
}

fn opt_digest(obj: &Object, key: &str) -> Result<Option<Sha256Digest>, EnvelopeError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::String(hex)) => Sha256Digest::from_hex(hex)
            .map(Some)
            .map_err(|_| EnvelopeError::Invalid("invalid optional digest")),
        Some(_) => Err(EnvelopeError::Invalid("optional digest must be string")),
    }
}

/// An unforgeable, single-use dispatch handle binding the exact authorized
/// payload bytes, canonical audience, redeemed policy permit, policy/registry
/// versions, and commit-time approval evidence (`#239`, `#244`, `P1`).
///
/// `AuthorizedDispatch` does not implement `Clone`, `Copy`, `Default`, or
/// `Deserialize`. Its fields are private; only
/// [`AuthorizedDispatch::seal_from_allowed`] (which consumes [`EngineAllowed`]
/// and redeems its [`tatarus_policy::Permit`] against the active
/// [`PolicyStore`]) can create one.
///
/// ```compile_fail,E0308
/// fn duplicate(dispatch: &tatarus_engine::AuthorizedDispatch) -> tatarus_engine::AuthorizedDispatch {
///     dispatch.clone()
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn send_twice(dispatch: tatarus_engine::AuthorizedDispatch, now: tatarus_core::UnixMillis) {
///     let _ = dispatch.consume_for_send(now, |_, _| ());
///     let _ = dispatch.consume_for_send(now, |_, _| ());
/// }
/// ```
#[derive(Debug)]
pub struct AuthorizedDispatch {
    authorized: Authorized,
    payload: Vec<u8>,
    envelope: OperationEnvelope,
    reservation: Reservation,
    target: Target,
}

impl AuthorizedDispatch {
    /// Redeems the Engine's permit against `store` (`P1`) and seals its exact
    /// bytes, Registry route and [`DispatchSeal`] into a single-use
    /// [`AuthorizedDispatch`] (`#239`, `#244`).
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if permit redemption fails, the envelope is
    /// already expired at `now`, the route or deadline exceeds a registered
    /// grant, or canonical encoding fails.
    pub fn seal_from_allowed(
        allowed: EngineAllowed,
        store: &PolicyStore,
        seal: DispatchSeal,
        now: UnixMillis,
    ) -> Result<Self, EnvelopeError> {
        if now >= seal.expires_at {
            return Err(EnvelopeError::Expired);
        }
        if allowed
            .grant_deadline()
            .is_some_and(|deadline| seal.expires_at > deadline)
        {
            return Err(EnvelopeError::Invalid("dispatch outlives task grant"));
        }
        let authorized = allowed.permit.redeem(allowed.decision_input, store)?;
        let binding = authorized
            .input()
            .dispatch
            .as_ref()
            .ok_or(EnvelopeError::Invalid("missing dispatch binding"))?;
        if sha256(&allowed.payload) != binding.request_digest {
            return Err(EnvelopeError::PayloadDigestMismatch);
        }
        if allowed.target.audience.as_ref() != Some(&binding.audience) {
            return Err(EnvelopeError::AudienceMismatch);
        }
        if let Some(verified) = &allowed.dispatch_grant
            && !verified
                .grant()
                .allowed_audiences
                .contains(&binding.audience)
        {
            return Err(EnvelopeError::AudienceMismatch);
        }
        let mut envelope = OperationEnvelope {
            operation_id: binding.operation.clone(),
            payload_digest: binding.request_digest,
            audience: binding.audience.clone(),
            principal: authorized.principal().clone(),
            backend: authorized.backend().clone(),
            tool: authorized.tool().clone(),
            input_digest: authorized.input_digest(),
            floor_version: authorized.floor_version(),
            team_versions: authorized.team_versions().to_vec(),
            registry_version: binding.registry_version,
            expires_at: seal.expires_at,
            approval_digest: seal.approval_digest,
            expected_preview_digest: seal.expected_preview_digest,
            envelope_digest: Sha256Digest::from_bytes([0u8; 32]),
        };
        envelope.envelope_digest = envelope.compute_digest()?;
        Ok(Self {
            authorized,
            payload: allowed.payload,
            envelope,
            reservation: allowed.reservation,
            target: allowed.target,
        })
    }

    /// Inspects the immutable [`OperationEnvelope`] prior to dispatch.
    #[must_use]
    pub const fn envelope(&self) -> &OperationEnvelope {
        &self.envelope
    }

    /// The redeemed single-use [`Authorized`] policy proof.
    #[must_use]
    pub const fn authorized(&self) -> &Authorized {
        &self.authorized
    }

    /// The active budget reservation attached to this dispatch.
    #[must_use]
    pub const fn reservation(&self) -> Reservation {
        self.reservation
    }

    /// The resolved PEP target.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Produces a DSSE-signed [`OperationEnvelope`] ready to attach to the
    /// outbound request so the connector can independently verify it (`#244`).
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if integrity or signing fails.
    pub fn sign_envelope(&self, signer: &dyn Signer) -> Result<Envelope, EnvelopeError> {
        self.envelope.sign(signer)
    }

    /// Consumes this dispatch **once**, checks expiry and payload digest
    /// integrity, and passes the exact authorized bytes and
    /// [`OperationEnvelope`] to `send` (`#239`).
    ///
    /// The transport receives no second body or destination parameter.
    ///
    /// # Errors
    /// Returns [`EnvelopeError::Expired`], [`EnvelopeError::PayloadDigestMismatch`],
    /// or [`EnvelopeError::DigestMismatch`] without invoking `send`.
    pub fn consume_for_send<R, F>(self, now: UnixMillis, send: F) -> Result<R, EnvelopeError>
    where
        F: FnOnce(&[u8], &OperationEnvelope) -> R,
    {
        if now >= self.envelope.expires_at {
            return Err(EnvelopeError::Expired);
        }
        self.envelope.verify_integrity()?;
        if sha256(&self.payload) != self.envelope.payload_digest {
            return Err(EnvelopeError::PayloadDigestMismatch);
        }
        Ok(send(&self.payload, &self.envelope))
    }
}

/// Connector-verified [`OperationEnvelope`] (`#244`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOperationEnvelope {
    envelope: OperationEnvelope,
    signer_key_id: KeyId,
}

impl VerifiedOperationEnvelope {
    /// Verifies a DSSE-signed [`OperationEnvelope`] against trusted gateway
    /// `signers`, the connector's own `expected_audience`, the exact received
    /// `payload_bytes`, and `now` (`#244`).
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if signature, payload type, canonical bytes,
    /// expiry, audience, or payload digest checks fail.
    pub fn verify(
        dsse_envelope: &Envelope,
        signers: &[PublicKey],
        expected_audience: &ResourceUri,
        payload_bytes: &[u8],
        now: UnixMillis,
    ) -> Result<Self, EnvelopeError> {
        const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 32 * 1024;
        let resolve = |kid: &KeyId| signers.iter().find(|k| k.key_id() == *kid).cloned();
        let verified = dsse::verify(dsse_envelope, &resolve, MAX_ENVELOPE_PAYLOAD_BYTES)
            .map_err(|_| EnvelopeError::Signature)?;
        if verified.payload_type() != OPERATION_ENVELOPE_PAYLOAD_TYPE {
            return Err(EnvelopeError::Signature);
        }
        let parsed = tatarus_canon::parse(verified.payload(), &CanonLimits::DEFAULT)
            .map_err(|_| EnvelopeError::Invalid("non-canonical payload"))?;
        let envelope = OperationEnvelope::from_canonical_value(&parsed)?;
        if envelope.canonical_bytes()?.as_slice() != verified.payload() {
            return Err(EnvelopeError::Invalid("payload bytes not canonical"));
        }
        if now >= envelope.expires_at {
            return Err(EnvelopeError::Expired);
        }
        if &envelope.audience != expected_audience {
            return Err(EnvelopeError::AudienceMismatch);
        }
        if sha256(payload_bytes) != envelope.payload_digest {
            return Err(EnvelopeError::PayloadDigestMismatch);
        }
        let signer_key_id = verified
            .signers()
            .iter()
            .next()
            .ok_or(EnvelopeError::Signature)?
            .clone();
        Ok(Self {
            envelope,
            signer_key_id,
        })
    }

    /// The verified immutable [`OperationEnvelope`].
    #[must_use]
    pub const fn envelope(&self) -> &OperationEnvelope {
        &self.envelope
    }

    /// The trusted signer key identifier that attested this envelope.
    #[must_use]
    pub const fn signer_key_id(&self) -> &KeyId {
        &self.signer_key_id
    }
}

/// Bounded single-use replay cache for verified [`OperationEnvelope`]s (`#244`).
#[derive(Debug, Default)]
pub struct OperationEnvelopeReplayCache {
    seen: BTreeMap<(OperationId, Sha256Digest), UnixMillis>,
}

impl OperationEnvelopeReplayCache {
    /// Creates an empty replay cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes `verified` once. A second presentation of the same
    /// `(operation_id, envelope_digest)` fails closed with
    /// [`EnvelopeError::Replayed`].
    ///
    /// # Errors
    /// Returns [`EnvelopeError::Expired`], [`EnvelopeError::Replayed`], or
    /// [`EnvelopeError::ReplayCacheFull`].
    pub fn consume(
        &mut self,
        verified: &VerifiedOperationEnvelope,
        now: UnixMillis,
    ) -> Result<(), EnvelopeError> {
        let env = verified.envelope();
        if now >= env.expires_at {
            return Err(EnvelopeError::Expired);
        }
        let key = (env.operation_id.clone(), env.envelope_digest);
        if self.seen.contains_key(&key) {
            return Err(EnvelopeError::Replayed);
        }
        if self.seen.len() >= MAX_ENVELOPE_REPLAY_ENTRIES {
            self.seen.retain(|_, exp| now < *exp);
            if self.seen.len() >= MAX_ENVELOPE_REPLAY_ENTRIES {
                return Err(EnvelopeError::ReplayCacheFull);
            }
        }
        self.seen.insert(key, env.expires_at);
        Ok(())
    }
}
