//! Strict WebAuthn Level 2 assertion verification (`ADR 0012`, `APR-031`, `APR-063`, `APR-064`).
//!
//! Every approver signature is verified against an [`ApproverEntry`] and
//! [`Credential`] from a verified [`tatarus_registry::Registry`]:
//! - the credential must not belong to a revoked approver and its `rp_id` must
//!   equal the Approval Verifier's relying-party ID;
//! - `clientDataJSON` must be strict JSON (`tatarus_canon::parse`) with
//!   `type == "webauthn.get"`, the exact HTTPS origin of the Approval Verifier,
//!   `crossOrigin` absent or `false`, `topOrigin` absent, and `challenge` equal
//!   to `base64url(SHA-256("tatarusgate/webauthn-challenge/v1\x00" || challenge_id || H))`;
//! - `authenticatorData` must match `SHA-256(rp_id)`, set **both** `UP` and
//!   `UV`, keep backup flags consistent (`!(BS && !BE)`), carry no registration
//!   attested credential data (`AT == 0`), and keep extension presence
//!   consistent with `ED`;
//! - ES256 signatures must pass **both** strict minimal ASN.1 DER parsing into
//!   fixed `(r, s)` verification and AWS-LC's ASN.1 verifier;
//! - `signCount` rollback (`sign_count <= stored_sign_count` when either is
//!   non-zero) is checked **after** cryptographic signature verification so
//!   only a genuine key holder can trigger a cloned-authenticator error.

use tatarus_canon::{Limits, Object, Value, parse};
use tatarus_core::{KeyId, PersonId, RuleId, Sha256Digest, UserHandle};
use tatarus_crypto::{SignatureAlgorithm, b64url_encode, constant_time_eq, sha256};
use tatarus_registry::{ApproverEntry, Credential, CredentialId};

use crate::payment::PaymentTerms;
use crate::ticket::ChallengeId;

/// Domain tag for WebAuthn challenge derivation (`ADR 0012`).
pub const WEBAUTHN_CHALLENGE_DOMAIN: &[u8] = b"tatarusgate/webauthn-challenge/v1";

/// Maximum accepted byte length of `clientDataJSON`.
pub const MAX_CLIENT_DATA_BYTES: usize = 4096;

/// Maximum accepted byte length of `authenticatorData`.
pub const MAX_AUTHENTICATOR_DATA_BYTES: usize = 4096;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Validated Approval Verifier origin and WebAuthn relying-party identifier (`APR-063`, `APR-064`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    origin: String,
    rp_id: String,
    rp_id_hash: [u8; 32],
}

impl RelyingParty {
    /// Constructs a validated [`RelyingParty`].
    ///
    /// `origin` must be `https://<host>` or `https://<host>:<port>` with a
    /// canonical lowercase DNS host (no IP literal, path, query, fragment,
    /// userinfo, or trailing slash), and `rp_id` must equal `<host>` or be a
    /// registrable domain suffix of `<host>` on a dot boundary.
    ///
    /// # Errors
    /// Returns [`AssertionError::InvalidRelyingParty`] when `origin` or `rp_id`
    /// violates WebAuthn origin/RP-ID rules.
    pub fn new(origin: &str, rp_id: &str) -> Result<Self, AssertionError> {
        let Some(authority) = origin.strip_prefix("https://") else {
            return Err(AssertionError::InvalidRelyingParty(
                "approval origin must start with https://",
            ));
        };
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
        {
            return Err(AssertionError::InvalidRelyingParty(
                "approval origin must be scheme + host + optional port only",
            ));
        }
        let host = match authority.split_once(':') {
            Some((h, port)) => {
                if port.is_empty()
                    || port.starts_with('0')
                    || port.len() > 5
                    || !port.bytes().all(|byte| byte.is_ascii_digit())
                    || port.parse::<u16>().is_err()
                {
                    return Err(AssertionError::InvalidRelyingParty(
                        "approval origin port is invalid",
                    ));
                }
                h
            }
            None => authority,
        };
        if !is_valid_dns_name(host) || !is_valid_dns_name(rp_id) {
            return Err(AssertionError::InvalidRelyingParty(
                "approval host and rp_id must be valid lowercase DNS names, not IP literals",
            ));
        }
        if !host_matches_rp_id(host, rp_id) {
            return Err(AssertionError::InvalidRelyingParty(
                "rp_id must equal origin host or be a domain-label suffix of it",
            ));
        }
        let rp_id_hash = *sha256(rp_id.as_bytes()).as_bytes();
        Ok(Self {
            origin: origin.to_owned(),
            rp_id: rp_id.to_owned(),
            rp_id_hash,
        })
    }

    /// Expected `clientDataJSON.origin`.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Expected WebAuthn relying-party identifier.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Precomputed `SHA-256(rp_id)`.
    #[must_use]
    pub const fn rp_id_hash(&self) -> &[u8; 32] {
        &self.rp_id_hash
    }
}

/// Server-held ceremony parameters against which an assertion is verified.
///
/// Every field comes from the Token Service's stored ticket, never from the
/// untrusted browser request (`ADR 0012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ceremony<'a> {
    /// Fresh challenge identifier issued by [`crate::Ticket::issue_challenge`].
    pub challenge_id: ChallengeId,
    /// Request binding digest `H` from the stored ticket.
    pub h: &'a Sha256Digest,
    /// Specific holding rule this ceremony signs for.
    pub rule_id: &'a RuleId,
}

/// Raw WebAuthn `AuthenticatorAssertionResponse` submitted by the signing page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionResponse<'a> {
    /// Presented credential identifier (`rawId` / base64url credential ID).
    pub credential_id: &'a str,
    /// Raw `authenticatorData` bytes.
    pub authenticator_data: &'a [u8],
    /// Raw UTF-8 `clientDataJSON` bytes.
    pub client_data_json: &'a [u8],
    /// Raw signature bytes (ASN.1 DER `ECDSA-Sig-Value` for ES256, 64 bytes for Ed25519).
    pub signature: &'a [u8],
}

/// Unforgeable witness that a registered authenticator signed `(challenge_id, H)`
/// with user presence and user verification at the Approval Verifier's origin.
///
/// All fields are private so only [`verify_assertion`] can construct one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    person: PersonId,
    user: Option<UserHandle>,
    key_id: KeyId,
    credential_id: CredentialId,
    challenge_id: ChallengeId,
    h: Sha256Digest,
    rule_id: RuleId,
    sign_count: u32,
    backed_up: bool,
    payment: Option<PaymentTerms>,
}

impl VerifiedAssertion {
    /// Person recorded in the Registry for the signing credential.
    #[must_use]
    pub fn person(&self) -> &PersonId {
        &self.person
    }

    /// Optional `UserHandle` associated with the approver in the Registry.
    #[must_use]
    pub fn user(&self) -> Option<&UserHandle> {
        self.user.as_ref()
    }

    /// RFC 7638 thumbprint `KeyId` of the signing public key.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// Verified WebAuthn credential identifier.
    #[must_use]
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    /// Challenge consumed by this assertion.
    #[must_use]
    pub const fn challenge_id(&self) -> ChallengeId {
        self.challenge_id
    }

    /// Request digest `H` bound into the signed challenge.
    #[must_use]
    pub const fn h(&self) -> &Sha256Digest {
        &self.h
    }

    /// Holding rule this assertion was signed for.
    #[must_use]
    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }

    /// New authenticator signature counter (`0` if the authenticator reports none).
    #[must_use]
    pub const fn sign_count(&self) -> u32 {
        self.sign_count
    }

    /// Whether the authenticator reported `BS == 1` (backed-up / synced passkey).
    #[must_use]
    pub const fn backed_up(&self) -> bool {
        self.backed_up
    }

    /// Whether the signed client data was a payment confirmation whose payee and
    /// amount were checked against a ticket's terms
    /// ([`crate::payment::verify_payment_assertion`], `APR-070`). `false` for an
    /// assertion from the standard ceremony.
    ///
    /// Which terms were checked is [`VerifiedAssertion::payment`];
    /// [`crate::Ticket::record_assertion`] compares them with the ticket's own.
    #[must_use]
    pub const fn payment_confirmed(&self) -> bool {
        self.payment.is_some()
    }

    /// The terms the browser's dialog was checked against, for a payment
    /// confirmation, and `None` for an assertion from the standard ceremony.
    #[must_use]
    pub const fn payment(&self) -> Option<&PaymentTerms> {
        self.payment.as_ref()
    }
}

/// Reasons a WebAuthn assertion failed verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssertionError {
    /// Relying-party origin or RP ID configuration is malformed.
    #[error("invalid relying party configuration: {0}")]
    InvalidRelyingParty(&'static str),
    /// Presented credential ID does not match the registered credential.
    #[error("credential id mismatch")]
    UnknownCredential,
    /// Approver is marked revoked in the Registry.
    #[error("approver is revoked in the Registry")]
    ApproverRevoked,
    /// Registered credential's `rp_id` disagrees with the verifier's `rp_id`.
    #[error("credential is scoped to another relying party")]
    CredentialRpIdMismatch,
    /// `clientDataJSON` failed size or strict JSON parsing checks.
    #[error("malformed clientDataJSON: {0}")]
    ClientData(&'static str),
    /// `clientDataJSON.type` is not the ceremony this verifier was asked to check:
    /// `"webauthn.get"` for [`verify_assertion`], `"payment.get"` for
    /// [`crate::payment::verify_payment_assertion`]. Neither accepts the other's.
    #[error("clientDataJSON type is not the expected ceremony type")]
    WrongCeremonyType,
    /// `clientDataJSON.challenge` does not match `SHA-256(domain || 0x00 || random || H)`.
    #[error("clientDataJSON challenge mismatch")]
    ChallengeMismatch,
    /// `clientDataJSON.origin` does not match the Approval Verifier origin.
    #[error("clientDataJSON origin mismatch")]
    OriginMismatch,
    /// Assertion came from a cross-origin or framed context (`crossOrigin` / `topOrigin`).
    #[error("cross-origin or framed WebAuthn assertion rejected")]
    CrossOriginFramed,
    /// `authenticatorData` failed length or structural flag checks.
    #[error("malformed authenticatorData: {0}")]
    AuthenticatorData(&'static str),
    /// `authenticatorData.rpIdHash` does not match `SHA-256(rp_id)`.
    #[error("authenticatorData rpIdHash mismatch")]
    RpIdHashMismatch,
    /// User Presence (`UP`) bit is clear.
    #[error("user presence flag (UP) not set")]
    UserNotPresent,
    /// User Verification (`UV`) bit is clear (`APR-031`).
    #[error("user verification flag (UV) not set")]
    UserNotVerified,
    /// Cryptographic signature or strict DER encoding is invalid.
    #[error("cryptographic assertion signature invalid")]
    InvalidSignature,
    /// Post-signature `signCount` did not advance (`sign_count <= stored_sign_count`).
    #[error("authenticator signature counter did not advance (possible cloned key)")]
    ClonedAuthenticator,
    /// The `payment` member of a payment confirmation's client data is missing or
    /// is not the shape a browser writes.
    #[error("malformed payment data in clientDataJSON: {0}")]
    PaymentData(&'static str),
    /// The payment data names another relying party or another top-level origin
    /// than the Approval Verifier's.
    #[error("payment data names another relying party or top-level origin")]
    PaymentRelyingPartyMismatch,
    /// The payee the browser showed is not the ticket's payee (`APR-070`). Raised
    /// only for a validly signed assertion, so it is evidence of a lying page.
    #[error("the payee the browser showed is not the ticket's payee")]
    PayeeMismatch,
    /// The amount or currency the browser showed is not the ticket's (`APR-070`).
    /// Raised only for a validly signed assertion.
    #[error("the amount the browser showed is not the ticket's amount")]
    AmountMismatch,
    /// The instrument name or icon the browser showed is not the one this
    /// deployment passes. Raised only for a validly signed assertion.
    #[error("the instrument the browser showed is not the deployment's")]
    InstrumentMismatch,
    /// The payment terms were read from another request than the ceremony is
    /// for: their `H` is not the ceremony's. Raised before any of the response
    /// is read, because it is a mistake in the caller and not a property of
    /// the response.
    #[error("the payment terms are for another request than the ceremony")]
    PaymentTermsForAnotherRequest,
}

/// Derives the 32-byte WebAuthn challenge `SHA-256(domain || 0x00 || challenge_id || H)` (`ADR 0012`).
#[must_use]
pub fn derive_webauthn_challenge(challenge_id: &ChallengeId, h: &Sha256Digest) -> Sha256Digest {
    let mut preimage = Vec::with_capacity(WEBAUTHN_CHALLENGE_DOMAIN.len().saturating_add(65));
    preimage.extend_from_slice(WEBAUTHN_CHALLENGE_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(challenge_id.as_bytes());
    preimage.extend_from_slice(h.as_bytes());
    sha256(&preimage)
}

/// Encodes [`derive_webauthn_challenge`] as unpadded base64url, matching `clientDataJSON.challenge`.
#[must_use]
pub fn encoded_webauthn_challenge(challenge_id: &ChallengeId, h: &Sha256Digest) -> String {
    b64url_encode(derive_webauthn_challenge(challenge_id, h).as_bytes())
}

/// `clientDataJSON.type` of the standard assertion ceremony.
const ASSERTION_CEREMONY_TYPE: &str = "webauthn.get";

/// Verifies a WebAuthn Level 2 assertion against a Registry [`ApproverEntry`] and [`Credential`].
///
/// # Errors
/// Returns [`AssertionError`] naming the exact verification step that failed.
pub fn verify_assertion(
    rp: &RelyingParty,
    approver: &ApproverEntry,
    credential: &Credential,
    stored_sign_count: u32,
    ceremony: &Ceremony<'_>,
    response: &AssertionResponse<'_>,
) -> Result<VerifiedAssertion, AssertionError> {
    verify_signed(
        rp,
        approver,
        credential,
        stored_sign_count,
        ceremony,
        response,
        ASSERTION_CEREMONY_TYPE,
        |_| Ok(None),
    )
}

/// The verification both ceremonies share. `ceremony_type` is the one value
/// `clientDataJSON.type` may have. `after_signature` sees the parsed client data
/// only once the signature and the counter have been checked, so what it
/// reports is about a response a registered key really signed; the terms it
/// returns, if any, become [`VerifiedAssertion::payment`].
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is a separate server-held fact; a struct would only rename them"
)]
pub(crate) fn verify_signed(
    rp: &RelyingParty,
    approver: &ApproverEntry,
    credential: &Credential,
    stored_sign_count: u32,
    ceremony: &Ceremony<'_>,
    response: &AssertionResponse<'_>,
    ceremony_type: &'static str,
    after_signature: impl FnOnce(&Object) -> Result<Option<PaymentTerms>, AssertionError>,
) -> Result<VerifiedAssertion, AssertionError> {
    if !constant_time_eq(
        response.credential_id.as_bytes(),
        credential.credential_id.as_str().as_bytes(),
    ) {
        return Err(AssertionError::UnknownCredential);
    }
    if approver.revoked {
        return Err(AssertionError::ApproverRevoked);
    }
    if !constant_time_eq(credential.rp_id.as_bytes(), rp.rp_id.as_bytes()) {
        return Err(AssertionError::CredentialRpIdMismatch);
    }
    if !approver.credentials.iter().any(|c| c == credential) {
        return Err(AssertionError::UnknownCredential);
    }

    let client_data = verify_client_data(rp, ceremony, response.client_data_json, ceremony_type)?;
    let (flags, sign_count) = verify_authenticator_data(rp, response.authenticator_data)?;

    let client_hash = sha256(response.client_data_json);
    let mut signed_bytes = Vec::with_capacity(response.authenticator_data.len().saturating_add(32));
    signed_bytes.extend_from_slice(response.authenticator_data);
    signed_bytes.extend_from_slice(client_hash.as_bytes());

    let sig_ok = match credential.public_key.algorithm() {
        SignatureAlgorithm::Es256 => {
            // Defense-in-depth: enforce strict minimal DER `ECDSA-Sig-Value` AND
            // verify through both AWS-LC's ASN.1 verifier and its fixed-width verifier.
            if let Some(fixed) = der_signature_to_fixed(response.signature) {
                credential
                    .public_key
                    .verify_es256_der(&signed_bytes, response.signature)
                    .is_ok()
                    && credential.public_key.verify(&signed_bytes, &fixed).is_ok()
            } else {
                false
            }
        }
        SignatureAlgorithm::Ed25519 => credential
            .public_key
            .verify(&signed_bytes, response.signature)
            .is_ok(),
    };
    if !sig_ok {
        return Err(AssertionError::InvalidSignature);
    }

    // Checked strictly AFTER cryptographic verification so unauthenticated noise
    // cannot raise false cloned-authenticator alerts.
    //
    // TG-AUD M-92-1: the timing difference between "signature invalid" and
    // "signature valid, clone detected" is an accepted side-channel.  It is
    // impractical to exploit: tickets are single-use and challenges expire
    // after 5 minutes, so an attacker cannot accumulate enough timing
    // samples to distinguish the two paths.
    if (stored_sign_count != 0 || sign_count != 0) && sign_count <= stored_sign_count {
        return Err(AssertionError::ClonedAuthenticator);
    }
    let payment = after_signature(&client_data)?;

    Ok(VerifiedAssertion {
        person: approver.person.clone(),
        user: approver.user.clone(),
        key_id: credential.public_key.key_id().clone(),
        credential_id: credential.credential_id.clone(),
        challenge_id: ceremony.challenge_id,
        h: *ceremony.h,
        rule_id: ceremony.rule_id.clone(),
        sign_count,
        backed_up: (flags & FLAG_BS) != 0,
        payment,
    })
}

fn verify_client_data(
    rp: &RelyingParty,
    ceremony: &Ceremony<'_>,
    client_data_json: &[u8],
    ceremony_type: &str,
) -> Result<Object, AssertionError> {
    if client_data_json.is_empty() || client_data_json.len() > MAX_CLIENT_DATA_BYTES {
        return Err(AssertionError::ClientData("empty or exceeds 4096 bytes"));
    }
    let limits = Limits {
        max_bytes: MAX_CLIENT_DATA_BYTES,
        max_depth: 8,
        max_nodes: 64,
    };
    let parsed = parse(client_data_json, &limits)
        .map_err(|_| AssertionError::ClientData("not strict JSON"))?;
    let Value::Object(obj) = parsed else {
        return Err(AssertionError::ClientData("root must be a JSON object"));
    };
    let str_field = |k: &str| -> Option<&str> {
        match obj.get(k)? {
            Value::String(s) => Some(s.as_str()),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::Array(_)
            | Value::Object(_) => None,
        }
    };
    if str_field("type") != Some(ceremony_type) {
        return Err(AssertionError::WrongCeremonyType);
    }
    let expected_challenge = encoded_webauthn_challenge(&ceremony.challenge_id, ceremony.h);
    let Some(got_challenge) = str_field("challenge") else {
        return Err(AssertionError::ChallengeMismatch);
    };
    if !constant_time_eq(got_challenge.as_bytes(), expected_challenge.as_bytes()) {
        return Err(AssertionError::ChallengeMismatch);
    }
    let Some(got_origin) = str_field("origin") else {
        return Err(AssertionError::OriginMismatch);
    };
    if !constant_time_eq(got_origin.as_bytes(), rp.origin.as_bytes()) {
        return Err(AssertionError::OriginMismatch);
    }
    let cross_origin = match obj.get("crossOrigin") {
        None => false,
        Some(v) => v.as_bool() != Some(false),
    };
    if cross_origin || obj.get("topOrigin").is_some() {
        return Err(AssertionError::CrossOriginFramed);
    }
    Ok(obj)
}

fn verify_authenticator_data(
    rp: &RelyingParty,
    auth_data: &[u8],
) -> Result<(u8, u32), AssertionError> {
    if auth_data.len() > MAX_AUTHENTICATOR_DATA_BYTES {
        return Err(AssertionError::AuthenticatorData("exceeds 4096 bytes"));
    }
    let (rp_id_hash, rest) = auth_data
        .split_first_chunk::<32>()
        .ok_or(AssertionError::AuthenticatorData("shorter than 37 bytes"))?;
    let (&flags, rest) = rest
        .split_first()
        .ok_or(AssertionError::AuthenticatorData("shorter than 37 bytes"))?;
    let (counter_bytes, extensions) = rest
        .split_first_chunk::<4>()
        .ok_or(AssertionError::AuthenticatorData("shorter than 37 bytes"))?;

    if !constant_time_eq(rp_id_hash, &rp.rp_id_hash) {
        return Err(AssertionError::RpIdHashMismatch);
    }
    if (flags & FLAG_UP) == 0 {
        return Err(AssertionError::UserNotPresent);
    }
    if (flags & FLAG_UV) == 0 {
        return Err(AssertionError::UserNotVerified);
    }
    if (flags & FLAG_BS) != 0 && (flags & FLAG_BE) == 0 {
        return Err(AssertionError::AuthenticatorData(
            "BS flag set while BE flag is clear",
        ));
    }
    if (flags & FLAG_AT) != 0 {
        return Err(AssertionError::AuthenticatorData(
            "AT attested credential data forbidden in webauthn.get assertion",
        ));
    }
    if (flags & FLAG_ED) == 0 && !extensions.is_empty() {
        return Err(AssertionError::AuthenticatorData(
            "trailing bytes when ED flag is clear",
        ));
    }
    if (flags & FLAG_ED) != 0 && extensions.is_empty() {
        return Err(AssertionError::AuthenticatorData(
            "ED flag set with empty extension payload",
        ));
    }
    Ok((flags, u32::from_be_bytes(*counter_bytes)))
}

/// Parses a strict minimal ASN.1 DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`)
/// into fixed-width 64-byte `r || s` representation.
///
/// Rejects indefinite/long-form lengths, negative integers, zero `r` or `s`,
/// redundant leading zero bytes, oversized coordinates (`> 32` bytes), and any
/// trailing bytes after the `SEQUENCE`.
#[must_use]
pub fn der_signature_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    let (&tag, rest) = der.split_first()?;
    let (&seq_len, body) = rest.split_first()?;
    if tag != 0x30 || seq_len >= 0x80 || usize::from(seq_len) != body.len() {
        return None;
    }
    let (r, rest) = parse_der_positive_integer(body)?;
    let (s, trailing) = parse_der_positive_integer(rest)?;
    if !trailing.is_empty() {
        return None;
    }
    let mut fixed = [0_u8; 64];
    let (r_out, s_out) = fixed.split_at_mut(32);
    copy_right_aligned(r_out, r)?;
    copy_right_aligned(s_out, s)?;
    Some(fixed)
}

fn parse_der_positive_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    if tag != 0x02 || len == 0 || len >= 0x80 {
        return None;
    }
    let (int_bytes, remaining) = rest.split_at_checked(usize::from(len))?;
    let (&first, tail) = int_bytes.split_first()?;
    if (first & 0x80) != 0 {
        return None;
    }
    if first != 0 {
        return Some((int_bytes, remaining));
    }
    // Leading 0x00 is legal in minimal DER iff the next byte has its MSB set.
    let (&second, _) = tail.split_first()?;
    if (second & 0x80) == 0 {
        return None;
    }
    Some((tail, remaining))
}

fn copy_right_aligned(dest: &mut [u8], magnitude: &[u8]) -> Option<()> {
    if magnitude.is_empty() {
        return None;
    }
    let pad = dest.len().checked_sub(magnitude.len())?;
    dest.get_mut(pad..)?.copy_from_slice(magnitude);
    Some(())
}

fn is_valid_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let mut labels: usize = 0;
    let mut all_numeric = true;
    for label in host.split('.') {
        labels = labels.saturating_add(1);
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    // Require at least two labels (not e.g. `localhost` or an IPv4 literal).
    labels >= 2 && !all_numeric
}

fn host_matches_rp_id(host: &str, rp_id: &str) -> bool {
    if host == rp_id {
        return true;
    }
    let Some(prefix) = host.strip_suffix(rp_id) else {
        return false;
    };
    prefix.ends_with('.')
}
