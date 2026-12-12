//! Enrolment: the registration half of WebAuthn Level 2, on the Verifier's
//! origin (`APR-017`, `APR-018`, `KEY-084`, `KEY-085`, `KEY-086`).
//!
//! An approver's authenticator is enrolled at the relying-party origin, after
//! a phishing-resistant sign-in at the identity provider. The sign-in itself
//! is outside this crate: the deployment's IdP bridge, having seen it, signs
//! an [`EnrolmentGrant`] that names the person, this origin, a short validity
//! and a nonce, and an allowlisted caller presents the grant to the desk API.
//! The Verifier checks the grant's signature against the one pinned bridge
//! key, opens a bounded [`EnrolmentSession`](EnrolmentState) for it, serves
//! the enrolment page, issues a single-use registration challenge, and
//! verifies the attestation the browser returns:
//!
//! * `clientDataJSON` is strict JSON of type `webauthn.create`, with the
//!   issued challenge and the exact origin, not cross-origin and not framed;
//! * `authenticatorData` carries this relying party's ID hash, user presence,
//!   user verification and attested credential data, and is not
//!   backup-eligible: a key that can be synced off the device is not the
//!   device-bound key `KEY-084` describes;
//! * the attested credential is 16 to 1023 bytes of identifier and an ES256
//!   COSE key. Ed25519 and every other algorithm are refused, because the
//!   Registry's loader accepts ES256 credentials only, and an entry that could
//!   never verify would make the approver look enrolled;
//! * the attestation format is `none`, or `packed` self-attestation whose
//!   signature verifies under the new key. Certificate chains are not
//!   evaluated: this product trusts the Registry signers, not authenticator
//!   vendors, to say whose key a credential is.
//!
//! What comes out is an [`ApproverEnrolment`]: the approver record exactly as
//! the Registry file carries it ([`ApproverEntry`] with one [`Credential`]),
//! the authenticator's AAGUID and sign count, the digest of the grant it was
//! enrolled under, and the identifiers of the credentials the person already
//! holds in the loaded Registry, which a re-enrolment replaces. The Verifier
//! never writes the Registry: two administrators take the document, drop the
//! replaced credentials, and sign the next Registry file (`APR-018`,
//! `KEY-085`). Until they do, the new key approves nothing. The Verifier holds
//! no private key of the authenticator at any point: the attestation carries
//! the public key and nothing else (`KEY-084`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::StatusCode;
use serde::{Deserialize, Serialize};
use tatarus_approval::{CHALLENGE_TTL, RelyingParty, der_signature_to_fixed};
use tatarus_canon::{Limits, Value, canonical_bytes_of, from_value, parse, parse_as};
use tatarus_core::{Clock, KeyId, PersonId, Sha256Digest, UnixMillis, UserHandle};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    PublicKey, SignatureAlgorithm, b64url_decode_strict, b64url_encode, constant_time_eq, random,
    sha256,
};
use tatarus_registry::{ApproverEntry, Credential, CredentialId, Registry};

/// The payload type of an [`EnrolmentGrant`] envelope. It is the Verifier's
/// own statement kind: the IdP bridge signs it and nothing else reads it.
pub const ENROLMENT_GRANT_PAYLOAD_TYPE: &str =
    "application/vnd.tatarusgate.enrolment-grant.v1+json";

/// The longest a grant may be valid for. Enrolment follows a sign-in; a grant
/// that lasts longer is a standing permission, which it must not be.
pub const MAX_GRANT_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// How long a registration challenge may be used: the same as the
/// ceremony's.
pub const REGISTRATION_CHALLENGE_TTL: Duration = CHALLENGE_TTL;

/// The largest `attestationObject`. A `none` or packed self-attestation of an
/// ES256 credential is a few hundred bytes; certificate chains, which are not
/// accepted, are what makes attestations large.
pub const MAX_ATTESTATION_OBJECT_BYTES: usize = 8 * 1024;

/// The largest `clientDataJSON`, as the ceremony bounds it.
pub const MAX_CLIENT_DATA_BYTES: usize = tatarus_approval::webauthn::MAX_CLIENT_DATA_BYTES;

/// The largest grant envelope the desk reads.
const MAX_GRANT_ENVELOPE_BYTES: usize = 16 * 1024;
/// The largest grant payload inside it.
const MAX_GRANT_PAYLOAD_BYTES: usize = 4 * 1024;
/// The longest base64url field the desk decodes; bounds the text before the
/// bytes are allocated.
const MAX_FIELD_CHARS: usize = 12 * 1024;
/// The most nonces remembered against replay. Each is dropped when its grant
/// expires, so this is reached only by a bridge that issues faster than
/// grants expire, which is refused as a full desk.
const MAX_REMEMBERED_NONCES: usize = 65_536;
/// Grant nonces are 16 to 64 bytes.
const NONCE_BYTES: std::ops::RangeInclusive<usize> = 16..=64;
/// Credential identifiers are 16 to 1023 bytes, as the Registry bounds them.
const CREDENTIAL_ID_BYTES: std::ops::RangeInclusive<usize> = 16..=1023;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// COSE algorithm identifier of ES256.
const COSE_ALG_ES256: i64 = -7;
/// COSE key type EC2.
const COSE_KTY_EC2: i64 = 2;
/// COSE curve P-256.
const COSE_CRV_P256: i64 = 1;

const ENVELOPE_LIMITS: Limits = Limits::new(MAX_GRANT_ENVELOPE_BYTES, 8, 256);
const PAYLOAD_LIMITS: Limits = Limits::new(MAX_GRANT_PAYLOAD_BYTES, 8, 64);
const CLIENT_DATA_LIMITS: Limits = Limits::new(MAX_CLIENT_DATA_BYTES, 8, 64);

/// What the IdP bridge signs after a phishing-resistant sign-in: permission
/// for one person to enrol one authenticator at this origin, soon.
///
/// The document is RFC 8785 canonical JSON inside a DSSE envelope of type
/// [`ENROLMENT_GRANT_PAYLOAD_TYPE`], signed by the deployment's IdP-bridge
/// key. The nonce makes each grant single use; the lifetime is bounded by
/// [`MAX_GRANT_LIFETIME`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentGrant {
    /// The person who signed in, as the Registry names approvers.
    pub person: PersonId,
    /// The same person as a user, when the bridge knows the handle; it is
    /// copied into the approver record so that self-approval rules can be
    /// decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserHandle>,
    /// The relying-party origin the authenticator is to be enrolled at. Must
    /// equal this Verifier's origin exactly.
    pub origin: String,
    /// When the bridge issued the grant.
    pub issued_at: UnixMillis,
    /// When the grant stops being usable; at most [`MAX_GRANT_LIFETIME`]
    /// after `issued_at`.
    pub expires_at: UnixMillis,
    /// 16 to 64 random bytes, base64url. A nonce is accepted once.
    pub nonce: String,
    /// Whether the authenticator is enrolled to confirm payments through
    /// Secure Payment Confirmation. The enrolment page then asks the browser
    /// for a platform authenticator and the payment extension, which is how
    /// the W3C specification and Chromium create a credential that the
    /// browser offers on a payment ticket's page. Absent means `false`: a
    /// grant without the member is the grant this desk accepted before the
    /// member existed, and a grant that is not for a payment is written
    /// without it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub payment: bool,
}

/// Whether `flag` is `false`, so that a grant that is not for a payment is
/// written without the member.
fn is_false(flag: &bool) -> bool {
    !*flag
}

/// What the enrolment desk keeps bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrolmentLimits {
    /// How many sessions are held at once, in any state. A session is dropped
    /// when its grant expires; until then it counts, so a bridge that issues
    /// grants nobody uses fills the desk and new grants are refused.
    pub max_open_sessions: usize,
    /// How many attestations may be refused on one session before it is
    /// void.
    pub max_refused_attestations: u8,
    /// The longest grant lifetime accepted; at most [`MAX_GRANT_LIFETIME`].
    pub max_grant_lifetime: Duration,
    /// How far a grant's `issued_at` may lie in this desk's future.
    pub clock_skew: Duration,
}

impl Default for EnrolmentLimits {
    fn default() -> Self {
        Self {
            max_open_sessions: 256,
            max_refused_attestations: 5,
            max_grant_lifetime: MAX_GRANT_LIFETIME,
            clock_skew: Duration::from_secs(60),
        }
    }
}

/// Why an attestation did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    /// No challenge was issued for the session, or it expired.
    #[error("no registration challenge is open for the session")]
    NoChallenge,
    /// `clientDataJSON` failed size or strict JSON checks.
    #[error("malformed clientDataJSON: {0}")]
    ClientData(&'static str),
    /// `clientDataJSON.type` is not `webauthn.create`.
    #[error("clientDataJSON is not a registration ceremony")]
    WrongCeremonyType,
    /// `clientDataJSON.challenge` is not the issued challenge.
    #[error("clientDataJSON challenge mismatch")]
    ChallengeMismatch,
    /// `clientDataJSON.origin` is not this origin.
    #[error("clientDataJSON origin mismatch")]
    OriginMismatch,
    /// The registration ran cross-origin or in a frame.
    #[error("cross-origin or framed registration rejected")]
    CrossOriginFramed,
    /// `attestationObject` is not the CBOR map WebAuthn defines.
    #[error("malformed attestationObject: {0}")]
    AttestationObject(&'static str),
    /// The attestation format is neither `none` nor packed self-attestation.
    #[error("unsupported attestation format")]
    UnsupportedFormat,
    /// A packed self-attestation's signature did not verify under the new key.
    #[error("self-attestation signature invalid")]
    InvalidSelfAttestation,
    /// `authenticatorData` failed length or structural checks.
    #[error("malformed authenticatorData: {0}")]
    AuthenticatorData(&'static str),
    /// `authenticatorData.rpIdHash` is not this relying party's.
    #[error("authenticatorData rpIdHash mismatch")]
    RpIdHashMismatch,
    /// The `UP` flag is clear.
    #[error("user presence flag (UP) not set")]
    UserNotPresent,
    /// The `UV` flag is clear.
    #[error("user verification flag (UV) not set")]
    UserNotVerified,
    /// The `BE` flag is set: the key can leave the device (`KEY-084`).
    #[error("the credential is backup-eligible, not device-bound")]
    NotDeviceBound,
    /// The `AT` flag is clear: no credential was attested.
    #[error("authenticatorData carries no attested credential")]
    NoAttestedCredential,
    /// The attested credential identifier is shorter than 16 bytes or longer
    /// than 1023.
    #[error("credential id must be 16 to 1023 bytes")]
    CredentialIdLength,
    /// The identifier the page presented is not the attested one.
    #[error("presented credential id is not the attested one")]
    CredentialIdMismatch,
    /// The COSE key is not an ES256 key.
    #[error("the credential's algorithm is not ES256")]
    UnsupportedAlgorithm,
    /// The COSE key is malformed or not on the curve.
    #[error("the credential public key is invalid")]
    InvalidPublicKey,
    /// The credential identifier or the public key is already enrolled in
    /// the Registry the desk holds, for this person or another. With
    /// attestation format `none` nothing proves the authenticator holds the
    /// key, so a copy of an enrolled credential could otherwise be written
    /// into a document, and the Registry loader would refuse the whole file
    /// that carried it.
    #[error("the credential identifier or public key is already enrolled in the Registry")]
    AlreadyEnrolled,
}

/// Why the enrolment desk did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum EnrolError {
    /// The grant envelope or its payload could not be read.
    #[error("the grant is malformed: {0}")]
    GrantMalformed(&'static str),
    /// The grant is not signed by the bridge key, is for another origin, is
    /// not valid now, or was used before.
    #[error("the grant was refused: {0}")]
    GrantRefused(&'static str),
    /// The desk holds as many sessions as it keeps.
    #[error("the desk holds as many enrolment sessions as it keeps")]
    Full,
    /// No session has that identifier, or it was dropped.
    #[error("no enrolment session has that identifier")]
    UnknownSession,
    /// The session can take no more steps.
    #[error("the enrolment session is {0}")]
    SessionClosed(&'static str),
    /// The submission could not be read.
    #[error("the submission is malformed: {0}")]
    Malformed(&'static str),
    /// The attestation did not verify.
    #[error("the attestation was refused: {0}")]
    Attestation(AttestationError),
    /// Too many attestations were refused on the session; it is void.
    #[error("too many refused attestations; the session is void")]
    Exhausted,
    /// The random source failed, or the document could not be written out.
    #[error("the enrolment desk could not complete the step")]
    Unavailable,
}

impl EnrolError {
    /// The HTTP status this refusal is reported with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::GrantMalformed(_) | Self::Malformed(_) => StatusCode::BAD_REQUEST,
            Self::GrantRefused(_) | Self::Attestation(_) => StatusCode::FORBIDDEN,
            Self::Full | Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::UnknownSession => StatusCode::NOT_FOUND,
            Self::SessionClosed(_) => StatusCode::CONFLICT,
            Self::Exhausted => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// The short code the caller is given: the kind of refusal, never why.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::GrantMalformed(_) | Self::Malformed(_) => "malformed",
            Self::GrantRefused(_) => "grant_refused",
            Self::Full => "enrolment_full",
            Self::UnknownSession => "unknown_session",
            Self::SessionClosed(_) => "session_closed",
            Self::Attestation(_) => "attestation_refused",
            Self::Exhausted => "exhausted",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Where an enrolment session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrolmentState {
    /// Opened for a grant; no challenge issued yet.
    Open,
    /// A registration challenge is out.
    Challenged,
    /// An attestation verified; the document is ready for the Registry
    /// signers.
    Attested,
    /// The grant ran out before an attestation verified.
    Expired,
    /// Too many attestations were refused.
    Void,
}

/// What the enrolment caller gets back for an accepted grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentOpened {
    /// The session, base64url: the token in the page's URL.
    pub session: String,
    /// The page the approver opens, on this origin.
    pub page_url: String,
    /// The person the grant names.
    pub person: String,
    /// When the session ends, with its grant.
    pub expires_at: UnixMillis,
}

/// A registration challenge, as the page hands it to
/// `navigator.credentials.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationChallenge {
    /// 32 random bytes, base64url. Single use; replaced by the next request.
    pub challenge: String,
    /// The relying-party ID.
    pub rp_id: String,
    /// The relying-party name the authenticator shows.
    pub rp_name: String,
    /// The user handle the authenticator stores, base64url: a digest of the
    /// person identifier, which is opaque and stable and names nobody.
    pub user_id: String,
    /// `user.name`: the person identifier.
    pub user_name: String,
    /// `user.displayName`: the person identifier.
    pub user_display_name: String,
    /// The COSE algorithms accepted: ES256 only.
    pub algorithms: Vec<i64>,
    /// Whether the grant is for a payment credential. The page then adds the
    /// payment extension and asks for a platform authenticator; otherwise it
    /// asks for neither.
    #[serde(default)]
    pub payment: bool,
    /// How long the challenge may be used, in milliseconds.
    pub expires_in_ms: u64,
}

/// An attestation as the enrolment page submits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationSubmission {
    /// The credential ID the authenticator presented (`rawId`), base64url.
    pub credential_id: String,
    /// `attestationObject`, base64url.
    pub attestation_object: String,
    /// `clientDataJSON`, base64url.
    pub client_data_json: String,
}

/// The desk's answer to an accepted attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationOutcome {
    /// Always [`EnrolmentState::Attested`].
    pub state: EnrolmentState,
    /// The enrolled credential.
    pub credential_id: String,
    /// `sha256:<hex>` of the canonical [`ApproverEnrolment`].
    pub document_sha256: String,
}

/// The enrolment, ready for two administrators to carry into the Registry.
///
/// `approver` is the record exactly as the Registry file holds it, so the
/// administrators copy it in; everything else is context for their decision.
/// The digest in [`EnrolmentStatus::document_sha256`] is the SHA-256 of this
/// document's RFC 8785 canonical bytes, which is how the hand-off is
/// identified out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproverEnrolment {
    /// The approver record: the person, the user handle from the grant, the
    /// one new credential, not revoked.
    pub approver: ApproverEntry,
    /// The authenticator model, 32 hex characters.
    pub aaguid: String,
    /// The sign count at registration.
    pub sign_count: u32,
    /// `none` or `packed`.
    pub attestation_format: String,
    /// `sha256:<hex>` of the grant payload the enrolment ran under, so the
    /// record can be tied to the sign-in the bridge saw.
    pub grant_sha256: String,
    /// Whether a loaded Registry was consulted for `replaces`. When false,
    /// the administrators must look for existing credentials themselves.
    pub registry_checked: bool,
    /// The credentials the person already holds in the loaded Registry. A
    /// re-enrolment replaces them: the administrators drop every one of
    /// these when they add `approver` (`KEY-086`). The Verifier never keeps
    /// both without saying so.
    pub replaces: Vec<CredentialId>,
}

/// A session's state for the enrolment caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentStatus {
    /// The session.
    pub session: String,
    /// Where it is.
    pub state: EnrolmentState,
    /// The person.
    pub person: String,
    /// When the session ends.
    pub expires_at: UnixMillis,
    /// The document, once attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<ApproverEnrolment>,
    /// `sha256:<hex>` of the document's canonical bytes, once attested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_sha256: Option<String>,
}

/// What the enrolment page shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolPageModel {
    /// The session.
    pub session: String,
    /// The relying-party ID.
    pub rp_id: String,
    /// Where the session is.
    pub state: EnrolmentState,
    /// The person enrolling.
    pub person: String,
    /// How long the session has left, in milliseconds.
    pub expires_in_ms: u64,
}

/// An attestation that verified.
struct Attested {
    credential_id: CredentialId,
    public_key: PublicKey,
    aaguid: [u8; 16],
    sign_count: u32,
    format: &'static str,
}

struct Session {
    grant: EnrolmentGrant,
    grant_digest: Sha256Digest,
    challenge: Option<([u8; 32], UnixMillis)>,
    refused: u8,
    void: bool,
    document: Option<(ApproverEnrolment, Sha256Digest)>,
}

impl Session {
    fn state(&self, now: UnixMillis) -> EnrolmentState {
        if self.void {
            EnrolmentState::Void
        } else if self.document.is_some() {
            EnrolmentState::Attested
        } else if now >= self.grant.expires_at {
            EnrolmentState::Expired
        } else if self.challenge.is_some() {
            EnrolmentState::Challenged
        } else {
            EnrolmentState::Open
        }
    }

    /// The step a session in a terminal state refuses.
    fn open_for_steps(&self, now: UnixMillis) -> Result<(), EnrolError> {
        match self.state(now) {
            EnrolmentState::Open | EnrolmentState::Challenged => Ok(()),
            EnrolmentState::Attested => Err(EnrolError::SessionClosed("attested")),
            EnrolmentState::Expired => Err(EnrolError::SessionClosed("expired")),
            EnrolmentState::Void => Err(EnrolError::SessionClosed("void")),
        }
    }
}

struct Inner {
    sessions: BTreeMap<String, Session>,
    /// Nonces of accepted grants, each with its grant's expiry.
    nonces: BTreeMap<Vec<u8>, UnixMillis>,
    registry: Option<Registry>,
}

/// The enrolment desk: grants in, registration challenges out, attestations
/// verified, documents ready for the Registry signers.
pub struct EnrolmentDesk {
    inner: Mutex<Inner>,
    rp: RelyingParty,
    bridge_key: PublicKey,
    bridge_key_id: KeyId,
    clock: Arc<dyn Clock>,
    limits: EnrolmentLimits,
}

impl std::fmt::Debug for EnrolmentDesk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrolmentDesk")
            .field("rp_id", &self.rp.rp_id())
            .field("bridge_key_id", &self.bridge_key_id)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl EnrolmentDesk {
    /// A desk for the relying party `rp` that accepts grants signed by
    /// `bridge_key`.
    #[must_use]
    pub fn new(
        rp: RelyingParty,
        bridge_key: PublicKey,
        clock: Arc<dyn Clock>,
        limits: EnrolmentLimits,
    ) -> Self {
        let limits = EnrolmentLimits {
            max_grant_lifetime: limits.max_grant_lifetime.min(MAX_GRANT_LIFETIME),
            ..limits
        };
        Self {
            inner: Mutex::new(Inner {
                sessions: BTreeMap::new(),
                nonces: BTreeMap::new(),
                registry: None,
            }),
            bridge_key_id: bridge_key.key_id(),
            rp,
            bridge_key,
            clock,
            limits,
        }
    }

    /// Consults `registry` for the credentials a person already holds, so a
    /// re-enrolment reports what it replaces.
    #[must_use]
    pub fn with_registry(self, registry: Registry) -> Self {
        self.lock().registry = Some(registry);
        self
    }

    /// Replaces the Registry consulted for existing credentials.
    pub fn replace_registry(&self, registry: Registry) {
        self.lock().registry = Some(registry);
    }

    /// The relying party this desk enrols for.
    #[must_use]
    pub fn relying_party(&self) -> &RelyingParty {
        &self.rp
    }

    /// How many sessions are held, in any state.
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().sessions.len()
    }

    /// Opens a session for a signed grant, given as the JSON of its DSSE
    /// envelope.
    ///
    /// # Errors
    /// [`EnrolError::GrantMalformed`] when the envelope or its payload cannot
    /// be read, [`EnrolError::GrantRefused`] when the signature, origin,
    /// validity or nonce is wrong, [`EnrolError::Full`] when the desk holds
    /// as many sessions as it keeps, and [`EnrolError::Unavailable`] when the
    /// random source fails.
    pub fn open(&self, envelope_json: &[u8]) -> Result<EnrolmentOpened, EnrolError> {
        let now = self.clock.now();
        if envelope_json.len() > MAX_GRANT_ENVELOPE_BYTES {
            return Err(EnrolError::GrantMalformed("envelope too large"));
        }
        let envelope: Envelope = parse_as(envelope_json, &ENVELOPE_LIMITS)
            .map_err(|_| EnrolError::GrantMalformed("envelope"))?;
        // The type is compared before the payload is looked at, and the
        // signature covers it again.
        if envelope.payload_type != ENROLMENT_GRANT_PAYLOAD_TYPE {
            return Err(EnrolError::GrantRefused("payload type"));
        }
        let resolve = |id: &KeyId| (id == &self.bridge_key_id).then(|| self.bridge_key.clone());
        let verified = dsse::verify(&envelope, &resolve, MAX_GRANT_PAYLOAD_BYTES)
            .map_err(|_| EnrolError::GrantRefused("signature"))?;
        let value = parse(verified.payload(), &PAYLOAD_LIMITS)
            .map_err(|_| EnrolError::GrantMalformed("payload"))?;
        if tatarus_canon::to_canonical_bytes(&value) != verified.payload() {
            return Err(EnrolError::GrantMalformed("payload is not canonical"));
        }
        let grant: EnrolmentGrant =
            from_value(&value).map_err(|_| EnrolError::GrantMalformed("grant"))?;
        let grant_digest = sha256(verified.payload());

        if grant.origin != self.rp.origin() {
            return Err(EnrolError::GrantRefused("origin"));
        }
        if grant.expires_at <= grant.issued_at
            || grant.expires_at.since(grant.issued_at) > self.limits.max_grant_lifetime
        {
            return Err(EnrolError::GrantRefused("lifetime"));
        }
        if now.plus(self.limits.clock_skew) < grant.issued_at {
            return Err(EnrolError::GrantRefused("not yet valid"));
        }
        if now >= grant.expires_at {
            return Err(EnrolError::GrantRefused("expired"));
        }
        let nonce =
            b64url_decode_strict(&grant.nonce).map_err(|_| EnrolError::GrantMalformed("nonce"))?;
        if !NONCE_BYTES.contains(&nonce.len()) {
            return Err(EnrolError::GrantMalformed("nonce"));
        }

        let mut inner = self.lock();
        inner
            .sessions
            .retain(|_, session| now < session.grant.expires_at);
        inner.nonces.retain(|_, expires_at| now < *expires_at);
        if inner.nonces.contains_key(&nonce) {
            return Err(EnrolError::GrantRefused("replayed"));
        }
        if inner.sessions.len() >= self.limits.max_open_sessions
            || inner.nonces.len() >= MAX_REMEMBERED_NONCES
        {
            return Err(EnrolError::Full);
        }
        let session =
            b64url_encode(&random::random_array::<32>().map_err(|_| EnrolError::Unavailable)?);
        let opened = EnrolmentOpened {
            session: session.clone(),
            page_url: format!("{}/enrol/{session}", self.rp.origin()),
            person: grant.person.as_str().to_owned(),
            expires_at: grant.expires_at,
        };
        inner.nonces.insert(nonce, grant.expires_at);
        inner.sessions.insert(
            session,
            Session {
                grant,
                grant_digest,
                challenge: None,
                refused: 0,
                void: false,
                document: None,
            },
        );
        Ok(opened)
    }

    /// A session's state, and its document once attested.
    ///
    /// # Errors
    /// [`EnrolError::UnknownSession`] when no session has the identifier.
    pub fn status(&self, session: &str) -> Result<EnrolmentStatus, EnrolError> {
        let now = self.clock.now();
        let inner = self.lock();
        let held = inner
            .sessions
            .get(session)
            .ok_or(EnrolError::UnknownSession)?;
        Ok(EnrolmentStatus {
            session: session.to_owned(),
            state: held.state(now),
            person: held.grant.person.as_str().to_owned(),
            expires_at: held.grant.expires_at,
            document: held.document.as_ref().map(|(document, _)| document.clone()),
            document_sha256: held
                .document
                .as_ref()
                .map(|(_, digest)| digest.to_prefixed()),
        })
    }

    /// What the enrolment page shows for a session.
    ///
    /// # Errors
    /// [`EnrolError::UnknownSession`] when no session has the identifier.
    pub fn page(&self, session: &str) -> Result<EnrolPageModel, EnrolError> {
        let now = self.clock.now();
        let inner = self.lock();
        let held = inner
            .sessions
            .get(session)
            .ok_or(EnrolError::UnknownSession)?;
        Ok(EnrolPageModel {
            session: session.to_owned(),
            rp_id: self.rp.rp_id().to_owned(),
            state: held.state(now),
            person: held.grant.person.as_str().to_owned(),
            expires_in_ms: millis(held.grant.expires_at.since(now)),
        })
    }

    /// Issues a fresh registration challenge for a session. A challenge not
    /// yet used is replaced, so a reloaded page gets one of its own.
    ///
    /// # Errors
    /// [`EnrolError::UnknownSession`], [`EnrolError::SessionClosed`] when the
    /// session is attested, expired or void, and [`EnrolError::Unavailable`]
    /// when the random source fails.
    pub fn challenge(&self, session: &str) -> Result<RegistrationChallenge, EnrolError> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let held = inner
            .sessions
            .get_mut(session)
            .ok_or(EnrolError::UnknownSession)?;
        held.open_for_steps(now)?;
        let challenge = random::random_array::<32>().map_err(|_| EnrolError::Unavailable)?;
        held.challenge = Some((challenge, now));
        Ok(RegistrationChallenge {
            challenge: b64url_encode(&challenge),
            rp_id: self.rp.rp_id().to_owned(),
            rp_name: self.rp.rp_id().to_owned(),
            user_id: b64url_encode(sha256(held.grant.person.as_str().as_bytes()).as_bytes()),
            user_name: held.grant.person.as_str().to_owned(),
            user_display_name: held.grant.person.as_str().to_owned(),
            algorithms: vec![COSE_ALG_ES256],
            payment: held.grant.payment,
            expires_in_ms: millis(REGISTRATION_CHALLENGE_TTL),
        })
    }

    /// Verifies an attestation and, when it holds, produces the document.
    ///
    /// # Errors
    /// [`EnrolError::Malformed`] when a field cannot be decoded,
    /// [`EnrolError::UnknownSession`], [`EnrolError::SessionClosed`],
    /// [`EnrolError::Attestation`] when the attestation does not verify,
    /// [`EnrolError::Exhausted`] when too many were refused, and
    /// [`EnrolError::Unavailable`] when the document cannot be written out.
    pub fn attest(
        &self,
        session: &str,
        submission: AttestationSubmission,
    ) -> Result<AttestationOutcome, EnrolError> {
        let now = self.clock.now();
        if submission.credential_id.is_empty() || submission.credential_id.len() > MAX_FIELD_CHARS {
            return Err(EnrolError::Malformed("credential_id"));
        }
        let attestation_object = decode_field(
            &submission.attestation_object,
            MAX_ATTESTATION_OBJECT_BYTES,
            "attestation_object",
        )?;
        let client_data_json = decode_field(
            &submission.client_data_json,
            MAX_CLIENT_DATA_BYTES,
            "client_data_json",
        )?;

        let mut inner = self.lock();
        let Inner {
            sessions, registry, ..
        } = &mut *inner;
        let registry = registry.as_ref();
        let held = sessions
            .get_mut(session)
            .ok_or(EnrolError::UnknownSession)?;
        held.open_for_steps(now)?;
        // A challenge answers once. It is taken here, so that an answer that
        // is refused spends it as an answer that holds does: the page asks
        // for a fresh one when the approver presses the button again.
        let challenge = match held.challenge.take() {
            Some((challenge, issued_at))
                if now >= issued_at && now.since(issued_at) <= REGISTRATION_CHALLENGE_TTL =>
            {
                challenge
            }
            Some(_) | None => return Err(EnrolError::Attestation(AttestationError::NoChallenge)),
        };
        // The Registry is read as it stands now, not as it stood when the
        // session opened: a reload in between may have changed what the
        // person holds (`KEY-086`).
        let checked = match registry {
            Some(registry) if spelled_differently(registry, &held.grant.person) => Err(
                EnrolError::GrantRefused("person is spelled differently in the Registry"),
            ),
            _ => verify_attestation(
                &self.rp,
                &challenge,
                &submission.credential_id,
                &attestation_object,
                &client_data_json,
            )
            .map_err(EnrolError::Attestation)
            .and_then(|attested| match registry {
                Some(registry) if already_enrolled(registry, &attested) => {
                    Err(EnrolError::Attestation(AttestationError::AlreadyEnrolled))
                }
                _ => Ok(attested),
            }),
        };
        let attested = match checked {
            Ok(attested) => attested,
            Err(refusal) => {
                held.refused = held.refused.saturating_add(1);
                if held.refused >= self.limits.max_refused_attestations {
                    held.void = true;
                    return Err(EnrolError::Exhausted);
                }
                return Err(refusal);
            }
        };
        let (replaces, registry_checked) = match registry {
            Some(registry) => (credentials_held(registry, &held.grant.person), true),
            None => (Vec::new(), false),
        };

        let document = ApproverEnrolment {
            approver: ApproverEntry {
                person: held.grant.person.clone(),
                user: held.grant.user.clone(),
                credentials: vec![Credential {
                    credential_id: attested.credential_id.clone(),
                    public_key: attested.public_key,
                    rp_id: self.rp.rp_id().to_owned(),
                    enrolled_at: now,
                }],
                revoked: false,
            },
            aaguid: hex(&attested.aaguid),
            sign_count: attested.sign_count,
            attestation_format: attested.format.to_owned(),
            grant_sha256: held.grant_digest.to_prefixed(),
            registry_checked,
            replaces,
        };
        let digest = sha256(&canonical_bytes_of(&document).map_err(|_| EnrolError::Unavailable)?);
        let outcome = AttestationOutcome {
            state: EnrolmentState::Attested,
            credential_id: attested.credential_id.as_str().to_owned(),
            document_sha256: digest.to_prefixed(),
        };
        held.document = Some((document, digest));
        Ok(outcome)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // The state is consistent at every await-free step, so a poisoned
        // lock is taken back rather than refusing every enrolment.
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// The digest of an [`ApproverEnrolment`]: SHA-256 of its RFC 8785 canonical
/// bytes, as [`EnrolmentStatus::document_sha256`] reports it.
///
/// # Errors
/// Returns the encoder's error when the document cannot be written as
/// canonical JSON, which a document the desk produced never is.
pub fn document_digest(
    document: &ApproverEnrolment,
) -> Result<Sha256Digest, tatarus_canon::EncodeError> {
    Ok(sha256(&canonical_bytes_of(document)?))
}

/// Checks the session token's spelling: 32 bytes of canonical base64url.
#[must_use]
pub fn is_session_token(text: &str) -> bool {
    text.len() == 43 && b64url_decode_strict(text).is_ok_and(|bytes| bytes.len() == 32)
}

/// The identifiers of the credentials `person` holds in `registry`, which a
/// re-enrolment replaces. A revoked approver's are included: revocation is
/// how a lost authenticator is replaced.
fn credentials_held(registry: &Registry, person: &PersonId) -> Vec<CredentialId> {
    registry
        .approver_by_person(person)
        .map(|approver| {
            approver
                .credentials
                .iter()
                .map(|credential| credential.credential_id.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `registry` holds an approver whose name differs from `person`
/// only in the case of its letters. The Registry compares names exactly and
/// the ticket rules compare them without regard to case, so a name spelled
/// the other way would be a second approver to the first and one person to
/// the second. The lookup for what the person replaces would find nothing
/// and say so with the Registry checked, so the grant is refused instead.
fn spelled_differently(registry: &Registry, person: &PersonId) -> bool {
    registry.approvers().iter().any(|approver| {
        approver.person != *person
            && approver
                .person
                .as_str()
                .eq_ignore_ascii_case(person.as_str())
    })
}

/// Whether the attested credential's identifier or public key is already in
/// `registry`, under any approver. These are the two things the Registry
/// loader refuses to see twice (`CredentialIdShared`, `CredentialKeyShared`):
/// a document that repeats either could not be signed into a file that loads.
fn already_enrolled(registry: &Registry, attested: &Attested) -> bool {
    let key = attested.public_key.key_id();
    registry
        .approver_by_credential_id(&attested.credential_id)
        .is_some()
        || registry
            .approvers()
            .iter()
            .flat_map(|approver| approver.credentials.iter())
            .any(|credential| credential.public_key.key_id() == key)
}

fn decode_field(text: &str, max_bytes: usize, name: &'static str) -> Result<Vec<u8>, EnrolError> {
    if text.is_empty() || text.len() > MAX_FIELD_CHARS {
        return Err(EnrolError::Malformed(name));
    }
    let bytes = b64url_decode_strict(text).map_err(|_| EnrolError::Malformed(name))?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(EnrolError::Malformed(name));
    }
    Ok(bytes)
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(
            HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'),
        ));
    }
    out
}

/// Verifies a registration ceremony's `clientDataJSON` and
/// `attestationObject` for `rp` against the issued `challenge`.
fn verify_attestation(
    rp: &RelyingParty,
    challenge: &[u8; 32],
    presented_id: &str,
    attestation_object: &[u8],
    client_data_json: &[u8],
) -> Result<Attested, AttestationError> {
    verify_client_data(rp, challenge, client_data_json)?;
    let (format, statement, auth_data) = decode_attestation_object(attestation_object)?;
    let parsed = verify_authenticator_data(rp, auth_data)?;
    if !constant_time_eq(
        b64url_encode(&parsed.credential_id).as_bytes(),
        presented_id.as_bytes(),
    ) {
        return Err(AttestationError::CredentialIdMismatch);
    }
    let credential_id =
        CredentialId::parse(presented_id).map_err(|_| AttestationError::CredentialIdLength)?;
    let format = match format {
        "none" => {
            if !statement.is_empty() {
                return Err(AttestationError::AttestationObject(
                    "attStmt of format none is not empty",
                ));
            }
            "none"
        }
        "packed" => {
            verify_packed_self_attestation(
                &statement,
                &parsed.public_key,
                auth_data,
                client_data_json,
            )?;
            "packed"
        }
        _ => return Err(AttestationError::UnsupportedFormat),
    };
    Ok(Attested {
        credential_id,
        public_key: parsed.public_key,
        aaguid: parsed.aaguid,
        sign_count: parsed.sign_count,
        format,
    })
}

fn verify_client_data(
    rp: &RelyingParty,
    challenge: &[u8; 32],
    client_data_json: &[u8],
) -> Result<(), AttestationError> {
    if client_data_json.is_empty() || client_data_json.len() > MAX_CLIENT_DATA_BYTES {
        return Err(AttestationError::ClientData("empty or exceeds 4096 bytes"));
    }
    let parsed = parse(client_data_json, &CLIENT_DATA_LIMITS)
        .map_err(|_| AttestationError::ClientData("not strict JSON"))?;
    let Value::Object(object) = parsed else {
        return Err(AttestationError::ClientData("root must be a JSON object"));
    };
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    if text("type") != Some("webauthn.create") {
        return Err(AttestationError::WrongCeremonyType);
    }
    let Some(got_challenge) = text("challenge") else {
        return Err(AttestationError::ChallengeMismatch);
    };
    if !constant_time_eq(
        got_challenge.as_bytes(),
        b64url_encode(challenge).as_bytes(),
    ) {
        return Err(AttestationError::ChallengeMismatch);
    }
    let Some(got_origin) = text("origin") else {
        return Err(AttestationError::OriginMismatch);
    };
    if !constant_time_eq(got_origin.as_bytes(), rp.origin().as_bytes()) {
        return Err(AttestationError::OriginMismatch);
    }
    let cross_origin = match object.get("crossOrigin") {
        None => false,
        Some(value) => value.as_bool() != Some(false),
    };
    if cross_origin || object.get("topOrigin").is_some() {
        return Err(AttestationError::CrossOriginFramed);
    }
    Ok(())
}

/// The attested credential data of a registration.
struct ParsedAuthData {
    aaguid: [u8; 16],
    credential_id: Vec<u8>,
    public_key: PublicKey,
    sign_count: u32,
}

fn verify_authenticator_data(
    rp: &RelyingParty,
    auth_data: &[u8],
) -> Result<ParsedAuthData, AttestationError> {
    let short = || AttestationError::AuthenticatorData("shorter than its attested credential data");
    let (rp_id_hash, rest) = auth_data.split_first_chunk::<32>().ok_or_else(short)?;
    let (&flags, rest) = rest.split_first().ok_or_else(short)?;
    let (counter, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
    if !constant_time_eq(rp_id_hash, rp.rp_id_hash()) {
        return Err(AttestationError::RpIdHashMismatch);
    }
    if (flags & FLAG_UP) == 0 {
        return Err(AttestationError::UserNotPresent);
    }
    if (flags & FLAG_UV) == 0 {
        return Err(AttestationError::UserNotVerified);
    }
    if (flags & FLAG_BS) != 0 && (flags & FLAG_BE) == 0 {
        return Err(AttestationError::AuthenticatorData(
            "BS flag set while BE flag is clear",
        ));
    }
    if (flags & FLAG_BE) != 0 {
        return Err(AttestationError::NotDeviceBound);
    }
    if (flags & FLAG_AT) == 0 {
        return Err(AttestationError::NoAttestedCredential);
    }
    let (aaguid, rest) = rest.split_first_chunk::<16>().ok_or_else(short)?;
    let (length, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
    let length = usize::from(u16::from_be_bytes(*length));
    if !CREDENTIAL_ID_BYTES.contains(&length) {
        return Err(AttestationError::CredentialIdLength);
    }
    let (credential_id, rest) = rest.split_at_checked(length).ok_or_else(short)?;
    let (cose_key, rest) = cbor::decode(rest).map_err(|_| AttestationError::InvalidPublicKey)?;
    let public_key = cose_es256_key(&cose_key)?;
    if (flags & FLAG_ED) == 0 {
        if !rest.is_empty() {
            return Err(AttestationError::AuthenticatorData(
                "trailing bytes when ED flag is clear",
            ));
        }
    } else {
        let (extensions, after) = cbor::decode(rest)
            .map_err(|_| AttestationError::AuthenticatorData("extensions are not a CBOR map"))?;
        if !matches!(extensions, cbor::Item::Map(_)) || !after.is_empty() {
            return Err(AttestationError::AuthenticatorData(
                "extensions are not one CBOR map",
            ));
        }
    }
    Ok(ParsedAuthData {
        aaguid: *aaguid,
        credential_id: credential_id.to_vec(),
        public_key,
        sign_count: u32::from_be_bytes(*counter),
    })
}

/// Reads a COSE_Key as an ES256 key: `kty` EC2, `alg` ES256, `crv` P-256,
/// `x` and `y` of 32 bytes, and no other member.
fn cose_es256_key(item: &cbor::Item<'_>) -> Result<PublicKey, AttestationError> {
    let cbor::Item::Map(members) = item else {
        return Err(AttestationError::InvalidPublicKey);
    };
    let mut kty = None;
    let mut alg = None;
    let mut crv = None;
    let mut x = None;
    let mut y = None;
    for (key, value) in members {
        let cbor::Item::Int(label) = key else {
            return Err(AttestationError::InvalidPublicKey);
        };
        match (*label, value) {
            (1, cbor::Item::Int(v)) => kty = Some(*v),
            (3, cbor::Item::Int(v)) => alg = Some(*v),
            (-1, cbor::Item::Int(v)) => crv = Some(*v),
            (-2, cbor::Item::Bytes(v)) => x = Some(*v),
            (-3, cbor::Item::Bytes(v)) => y = Some(*v),
            _ => return Err(AttestationError::InvalidPublicKey),
        }
    }
    // The algorithm is decided before the key is read, so a well-formed key
    // of another algorithm is refused as such.
    if alg != Some(COSE_ALG_ES256) || kty != Some(COSE_KTY_EC2) {
        return Err(AttestationError::UnsupportedAlgorithm);
    }
    if crv != Some(COSE_CRV_P256) {
        return Err(AttestationError::InvalidPublicKey);
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(AttestationError::InvalidPublicKey);
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(AttestationError::InvalidPublicKey);
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    PublicKey::from_bytes(SignatureAlgorithm::Es256, &point)
        .map_err(|_| AttestationError::InvalidPublicKey)
}

/// `attStmt` of a packed self-attestation: `alg` ES256 and `sig`, nothing
/// else (`x5c` and `ecdaaKeyId` are refused), with `sig` verifying over
/// `authData || SHA-256(clientDataJSON)` under the new credential's own key.
fn verify_packed_self_attestation(
    statement: &[(cbor::Item<'_>, cbor::Item<'_>)],
    public_key: &PublicKey,
    auth_data: &[u8],
    client_data_json: &[u8],
) -> Result<(), AttestationError> {
    let mut alg = None;
    let mut sig = None;
    for (key, value) in statement {
        match (key, value) {
            (cbor::Item::Text("alg"), cbor::Item::Int(v)) => alg = Some(*v),
            (cbor::Item::Text("sig"), cbor::Item::Bytes(v)) => sig = Some(*v),
            _ => return Err(AttestationError::UnsupportedFormat),
        }
    }
    if alg != Some(COSE_ALG_ES256) {
        return Err(AttestationError::UnsupportedAlgorithm);
    }
    let Some(sig) = sig else {
        return Err(AttestationError::InvalidSelfAttestation);
    };
    let Some(fixed) = der_signature_to_fixed(sig) else {
        return Err(AttestationError::InvalidSelfAttestation);
    };
    let mut signed = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(sha256(client_data_json).as_bytes());
    if public_key.verify_es256_der(&signed, sig).is_err()
        || public_key.verify(&signed, &fixed).is_err()
    {
        return Err(AttestationError::InvalidSelfAttestation);
    }
    Ok(())
}

/// The members of an attestation statement, in the order written.
type Statement<'a> = Vec<(cbor::Item<'a>, cbor::Item<'a>)>;

/// Reads the attestation object: a CBOR map with exactly `fmt` (text),
/// `attStmt` (map) and `authData` (bytes).
fn decode_attestation_object(
    bytes: &[u8],
) -> Result<(&str, Statement<'_>, &[u8]), AttestationError> {
    let malformed = AttestationError::AttestationObject;
    let (item, rest) = cbor::decode(bytes).map_err(malformed)?;
    if !rest.is_empty() {
        return Err(malformed("trailing bytes"));
    }
    let cbor::Item::Map(members) = item else {
        return Err(malformed("root must be a CBOR map"));
    };
    let mut format = None;
    let mut statement = None;
    let mut auth_data = None;
    for (key, value) in members {
        match (key, value) {
            (cbor::Item::Text("fmt"), cbor::Item::Text(text)) => format = Some(text),
            (cbor::Item::Text("attStmt"), cbor::Item::Map(map)) => statement = Some(map),
            (cbor::Item::Text("authData"), cbor::Item::Bytes(data)) => auth_data = Some(data),
            _ => return Err(malformed("unexpected member")),
        }
    }
    match (format, statement, auth_data) {
        (Some(format), Some(statement), Some(auth_data)) => Ok((format, statement, auth_data)),
        _ => Err(malformed("fmt, attStmt and authData are required")),
    }
}

/// A strict reader for the CBOR an authenticator produces (RFC 8949):
/// definite lengths only, no tags, no floats, bounded depth and size.
mod cbor {
    /// One decoded item, borrowing the input.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Item<'a> {
        /// An integer; CBOR's two unsigned forms are folded into one.
        Int(i64),
        /// A byte string.
        Bytes(&'a [u8]),
        /// A text string.
        Text(&'a str),
        /// An array.
        Array(Vec<Item<'a>>),
        /// A map, in the order written. Repeated keys are refused.
        Map(Vec<(Item<'a>, Item<'a>)>),
        /// `false`, `true` or `null`.
        Simple(u8),
    }

    const MAX_DEPTH: u8 = 4;
    const MAX_ITEMS: usize = 64;

    /// Decodes one item and returns the bytes after it.
    pub(super) fn decode(input: &[u8]) -> Result<(Item<'_>, &[u8]), &'static str> {
        decode_at(input, 0)
    }

    fn argument(info: u8, rest: &[u8]) -> Result<(u64, &[u8]), &'static str> {
        match info {
            0..=23 => Ok((u64::from(info), rest)),
            24 => {
                let (&value, rest) = rest.split_first().ok_or("truncated")?;
                Ok((u64::from(value), rest))
            }
            25 => {
                let (value, rest) = rest.split_first_chunk::<2>().ok_or("truncated")?;
                Ok((u64::from(u16::from_be_bytes(*value)), rest))
            }
            26 => {
                let (value, rest) = rest.split_first_chunk::<4>().ok_or("truncated")?;
                Ok((u64::from(u32::from_be_bytes(*value)), rest))
            }
            27 => {
                let (value, rest) = rest.split_first_chunk::<8>().ok_or("truncated")?;
                Ok((u64::from_be_bytes(*value), rest))
            }
            _ => Err("indefinite or reserved length"),
        }
    }

    fn decode_at(input: &[u8], depth: u8) -> Result<(Item<'_>, &[u8]), &'static str> {
        if depth > MAX_DEPTH {
            return Err("too deep");
        }
        let (&head, rest) = input.split_first().ok_or("truncated")?;
        let major = head >> 5;
        let info = head & 0x1f;
        let (value, rest) = argument(info, rest)?;
        match major {
            0 => Ok((
                Item::Int(i64::try_from(value).map_err(|_| "integer too large")?),
                rest,
            )),
            1 => {
                let magnitude = i64::try_from(value).map_err(|_| "integer too large")?;
                Ok((Item::Int((-1_i64).saturating_sub(magnitude)), rest))
            }
            2 | 3 => {
                let length = usize::try_from(value).map_err(|_| "length too large")?;
                let (bytes, rest) = rest.split_at_checked(length).ok_or("truncated")?;
                if major == 2 {
                    Ok((Item::Bytes(bytes), rest))
                } else {
                    let text = std::str::from_utf8(bytes).map_err(|_| "text is not UTF-8")?;
                    Ok((Item::Text(text), rest))
                }
            }
            4 => {
                let count = usize::try_from(value).map_err(|_| "length too large")?;
                if count > MAX_ITEMS {
                    return Err("too many items");
                }
                let mut items = Vec::with_capacity(count);
                let mut rest = rest;
                for _ in 0..count {
                    let (item, after) = decode_at(rest, depth.saturating_add(1))?;
                    items.push(item);
                    rest = after;
                }
                Ok((Item::Array(items), rest))
            }
            5 => {
                let count = usize::try_from(value).map_err(|_| "length too large")?;
                if count > MAX_ITEMS {
                    return Err("too many items");
                }
                let mut members: Vec<(Item<'_>, Item<'_>)> = Vec::with_capacity(count);
                let mut rest = rest;
                for _ in 0..count {
                    let (key, after) = decode_at(rest, depth.saturating_add(1))?;
                    let (item, after) = decode_at(after, depth.saturating_add(1))?;
                    if members.iter().any(|(existing, _)| *existing == key) {
                        return Err("repeated map key");
                    }
                    members.push((key, item));
                    rest = after;
                }
                Ok((Item::Map(members), rest))
            }
            7 => match info {
                20..=22 => Ok((Item::Simple(info), rest)),
                _ => Err("unsupported simple value or float"),
            },
            _ => Err("tags are not accepted"),
        }
    }
}
