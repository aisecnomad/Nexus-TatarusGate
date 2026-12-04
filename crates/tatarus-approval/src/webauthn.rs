//! WebAuthn assertions for approvals (specification, *Approval*: step 6,
//! *Signature*; step 8, *Mint and run*; and *Why the signature can be
//! trusted*).
//!
//! The Token Service calls [`verify_assertion`] on each assertion before it
//! records an approval, and records only the [`VerifiedAssertion`] that it
//! returns. The function checks that:
//!
//! 1. the credential is the one the Registry records for the approver;
//! 2. the client data is a `webauthn.get` made on the Approval Verifier's
//!    origin, not inside another origin, and answers the challenge derived
//!    from the ticket's challenge id and its `H`;
//! 3. the authenticator data names the Verifier's RP ID and says that the
//!    user was present and verified;
//! 4. the signature verifies under the Registry's key;
//! 5. the signature counter moved forward, unless the authenticator keeps
//!    none.
//!
//! The caller looks the credential up in the Registry by the `rawId` the
//! page sends, and afterwards stores the returned counter, replacing the old
//! value only if it is unchanged since the lookup.
//!
//! [`Ticket::record_approval`](crate::Ticket::record_approval) then checks
//! the result against the ticket: the same `H`, a challenge that the ticket
//! issued, used once and within 5 minutes, an eligible approver and, in
//! entry mode, the code.
//!
//! WebAuthn Level 3 expects a random challenge. Deriving it from `H` as well
//! is TatarusGate's own profile, as the specification says. The challenge id
//! is the fresh randomness; `H` binds the signature to the request.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tatarus_canon::{Limits, Value, parse};
use tatarus_crypto::{
    Ed25519PublicKey, Es256PublicKey, Sha256Digest, constant_time_eq, sha256, sha256_parts,
};

use crate::ticket::{PrincipalKind, VerifiedAssertion};

/// Separates the challenge derivation from every other use of SHA-256.
const CHALLENGE_LABEL: &[u8] = b"tatarus-approval/webauthn-challenge/v1";

/// Largest client data accepted. Browsers send a few hundred bytes.
pub const MAX_CLIENT_DATA_BYTES: usize = 2048;

/// Largest authenticator data accepted: the 37 fixed bytes and extensions.
pub const MAX_AUTHENTICATOR_DATA_BYTES: usize = 1024;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// The challenge that the signing page passes to `navigator.credentials.get`
/// for challenge id `challenge_id` of the ticket whose digest is `h`.
#[must_use]
pub fn webauthn_challenge(challenge_id: &[u8; 32], h: &Sha256Digest) -> [u8; 32] {
    sha256_parts(&[CHALLENGE_LABEL, challenge_id, &h.0]).0
}

/// [`webauthn_challenge`] as it appears in client data: base64url without
/// padding. The Token Service sends it to the signing page.
#[must_use]
pub fn encoded_challenge(challenge_id: &[u8; 32], h: &Sha256Digest) -> String {
    URL_SAFE_NO_PAD.encode(webauthn_challenge(challenge_id, h))
}

/// Why an assertion was refused. None of these is shown to the approver's
/// page in detail; the Token Service records it with the ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AssertionError {
    /// The relying party is configured wrongly.
    #[error("relying party misconfigured: {0}")]
    Config(&'static str),
    /// The credential id is not the approver's enrolled credential.
    #[error("credential is not the approver's")]
    UnknownCredential,
    /// The client data is not a JSON object of the expected form.
    #[error("client data malformed: {0}")]
    ClientData(&'static str),
    /// The client data is not from `navigator.credentials.get`.
    #[error("client data is not a webauthn.get")]
    Type,
    /// The challenge is not the one derived for this ticket.
    #[error("challenge does not match")]
    Challenge,
    /// The assertion was made on another origin.
    #[error("assertion was made on another origin")]
    Origin,
    /// The assertion was made in a frame inside another origin.
    #[error("assertion was made inside another origin")]
    CrossOrigin,
    /// The authenticator data is malformed.
    #[error("authenticator data malformed: {0}")]
    AuthenticatorData(&'static str),
    /// The authenticator data is for another RP ID.
    #[error("assertion is for another RP ID")]
    RpId,
    /// The authenticator did not see the user present.
    #[error("user was not present")]
    UserNotPresent,
    /// The authenticator did not verify the user.
    #[error("user was not verified")]
    UserNotVerified,
    /// The signature counter did not move forward: the authenticator may
    /// have been cloned.
    #[error("signature counter did not advance")]
    Counter,
    /// The signature does not verify, or is not strict DER for ES256.
    #[error("signature does not verify")]
    Signature,
}

/// The Approval Verifier as a WebAuthn relying party: the only origin whose
/// assertions count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    rp_id: String,
    origin: String,
    rp_id_hash: [u8; 32],
}

impl RelyingParty {
    /// `origin` is the Verifier's origin as a browser writes it
    /// (`https://host`, or `https://host:port` for a port other than 443),
    /// and `rp_id` is exactly its host.
    ///
    /// The RP ID may not be a parent domain of the host. WebAuthn would allow
    /// it, but then any sibling origin under that domain could ask for an
    /// assertion scoped to the Verifier's credentials, and the specification
    /// relies on no other origin being able to.
    ///
    /// # Errors
    /// [`AssertionError::Config`] for an origin that is not `https`, carries
    /// a path, user information, the default port or a port a browser would
    /// not write, or whose host is not a lowercase DNS name equal to
    /// `rp_id`.
    pub fn new(rp_id: &str, origin: &str) -> Result<Self, AssertionError> {
        let authority = origin
            .strip_prefix("https://")
            .ok_or(AssertionError::Config("origin must be https"))?;
        let host = match authority.rsplit_once(':') {
            Some((_, "443")) => {
                return Err(AssertionError::Config(
                    "a browser writes the origin without :443",
                ));
            }
            Some((host, port)) if is_canonical_port(port) => host,
            Some(_) => {
                return Err(AssertionError::Config(
                    "the port must be 1 to 65535 with no leading zero",
                ));
            }
            None => authority,
        };
        if !is_dns_name(host) {
            return Err(AssertionError::Config(
                "origin must be scheme and lowercase DNS host only",
            ));
        }
        if host != rp_id {
            return Err(AssertionError::Config(
                "the RP ID must be the Verifier's own host",
            ));
        }
        Ok(Self {
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            rp_id_hash: sha256(rp_id.as_bytes()).0,
        })
    }

    /// The RP ID.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The origin, as it must appear in client data.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// A port as a browser serializes it: 1 to 65535 in decimal, with no sign
/// and no leading zero (which also refuses port 0).
fn is_canonical_port(port: &str) -> bool {
    !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// A lowercase DNS name a browser accepts as an RP ID: LDH labels of 1 to 63
/// characters, at most 253 in all, and a last label that is not all digits,
/// so an IPv4 literal is refused.
fn is_dns_name(s: &str) -> bool {
    let ldh = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    s.len() <= 253
        && s.split('.').all(ldh)
        && s.rsplit('.')
            .next()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

/// An approver's public key, as the Registry records it under a second
/// administrator's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverKey {
    /// COSE algorithm -7: ECDSA on P-256 with SHA-256.
    Es256(Es256PublicKey),
    /// COSE algorithm -8: `EdDSA` with Ed25519.
    Ed25519(Ed25519PublicKey),
}

/// One enrolled authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredCredential {
    /// The approver's identity (opaque IdP subject).
    pub approver: String,
    /// Human or workload. Only a human approves; the ticket checks it.
    pub kind: PrincipalKind,
    /// The WebAuthn credential id.
    pub credential_id: Vec<u8>,
    /// The public key.
    pub key: ApproverKey,
    /// The last signature counter seen: 0 for a new credential, and always
    /// 0 for an authenticator that keeps no counter.
    pub sign_count: u32,
}

/// What the signing page returns from `navigator.credentials.get`.
#[derive(Debug, Clone, Copy)]
pub struct AssertionResponse<'a> {
    /// `rawId`.
    pub credential_id: &'a [u8],
    /// `response.clientDataJSON`, exactly as the browser produced it.
    pub client_data_json: &'a [u8],
    /// `response.authenticatorData`.
    pub authenticator_data: &'a [u8],
    /// `response.signature`: DER for ES256, 64 bytes for Ed25519.
    pub signature: &'a [u8],
}

/// The ceremony an assertion answers.
#[derive(Debug, Clone, Copy)]
pub struct Ceremony<'a> {
    /// The challenge id that [`Ticket::issue_challenge`](crate::Ticket::issue_challenge)
    /// returned when the page loaded. The page sends it back; a wrong one
    /// fails the challenge check here, and the ticket checks that it issued
    /// it.
    pub challenge_id: [u8; 32],
    /// `H` from the Token Service's own ticket, never from the page.
    pub h: &'a Sha256Digest,
    /// The holding rule the approver signs for. The ticket checks it.
    pub rule_id: &'a str,
    /// The entry code the approver typed, if any. The ticket checks it.
    pub entry_code: Option<&'a str>,
}

/// A verified assertion, and what the Token Service stores from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// What [`Ticket::record_approval`](crate::Ticket::record_approval)
    /// takes.
    pub assertion: VerifiedAssertion,
    /// The new signature counter, to store on the credential.
    pub sign_count: u32,
    /// The authenticator says the credential is backed up (a synced
    /// passkey).
    pub backed_up: bool,
}

/// Verifies one assertion for a ticket (module documentation).
///
/// # Errors
/// [`AssertionError`] naming the first check that failed.
pub fn verify_assertion(
    rp: &RelyingParty,
    credential: &RegisteredCredential,
    ceremony: &Ceremony<'_>,
    response: &AssertionResponse<'_>,
) -> Result<Verified, AssertionError> {
    if !constant_time_eq(response.credential_id, &credential.credential_id) {
        return Err(AssertionError::UnknownCredential);
    }
    check_client_data(rp, ceremony, response.client_data_json)?;
    let (flags, sign_count) = check_authenticator_data(rp, response.authenticator_data)?;
    let mut signed = Vec::with_capacity(response.authenticator_data.len().saturating_add(32));
    signed.extend_from_slice(response.authenticator_data);
    signed.extend_from_slice(&sha256(response.client_data_json).0);
    let verified = match &credential.key {
        ApproverKey::Es256(key) => der_signature_to_fixed(response.signature)
            .is_some_and(|fixed| key.verify(&signed, &fixed).is_ok()),
        ApproverKey::Ed25519(key) => key.verify(&signed, response.signature).is_ok(),
    };
    if !verified {
        return Err(AssertionError::Signature);
    }
    // After the signature, so that only the key holder can raise the
    // cloned-authenticator signal. A counter of 0 on both sides means the
    // authenticator keeps none.
    if (credential.sign_count != 0 || sign_count != 0) && sign_count <= credential.sign_count {
        return Err(AssertionError::Counter);
    }
    Ok(Verified {
        assertion: VerifiedAssertion {
            challenge_id: ceremony.challenge_id,
            h: *ceremony.h,
            approver: credential.approver.clone(),
            approver_kind: credential.kind,
            rule_id: ceremony.rule_id.to_owned(),
            entry_code: ceremony.entry_code.map(str::to_owned),
        },
        sign_count,
        backed_up: flags & FLAG_BS != 0,
    })
}

fn check_client_data(
    rp: &RelyingParty,
    ceremony: &Ceremony<'_>,
    client_data_json: &[u8],
) -> Result<(), AssertionError> {
    if client_data_json.len() > MAX_CLIENT_DATA_BYTES {
        return Err(AssertionError::ClientData("too large"));
    }
    // The strict parser refuses duplicate members, so `type`, `challenge`
    // and `origin` each have one value that every reader agrees on.
    let value = parse(client_data_json, &Limits::default())
        .map_err(|_| AssertionError::ClientData("not strict JSON"))?;
    let data = value
        .as_object()
        .ok_or(AssertionError::ClientData("not an object"))?;
    let text = |name: &str| data.get(name).and_then(Value::as_str);
    if text("type") != Some("webauthn.get") {
        return Err(AssertionError::Type);
    }
    let expected = encoded_challenge(&ceremony.challenge_id, ceremony.h);
    if text("challenge") != Some(expected.as_str()) {
        return Err(AssertionError::Challenge);
    }
    if text("origin") != Some(rp.origin()) {
        return Err(AssertionError::Origin);
    }
    let framed = match data.get("crossOrigin") {
        None => false,
        Some(v) => v.as_bool() != Some(false),
    };
    if framed || data.get("topOrigin").is_some() {
        return Err(AssertionError::CrossOrigin);
    }
    Ok(())
}

/// Returns the flags and the signature counter.
fn check_authenticator_data(
    rp: &RelyingParty,
    auth_data: &[u8],
) -> Result<(u8, u32), AssertionError> {
    if auth_data.len() > MAX_AUTHENTICATOR_DATA_BYTES {
        return Err(AssertionError::AuthenticatorData("too large"));
    }
    let (rp_id_hash, rest) = auth_data
        .split_first_chunk::<32>()
        .ok_or(AssertionError::AuthenticatorData("too short"))?;
    let (&flags, rest) = rest
        .split_first()
        .ok_or(AssertionError::AuthenticatorData("too short"))?;
    let (counter, extensions) = rest
        .split_first_chunk::<4>()
        .ok_or(AssertionError::AuthenticatorData("too short"))?;
    if !constant_time_eq(rp_id_hash, &rp.rp_id_hash) {
        return Err(AssertionError::RpId);
    }
    if flags & FLAG_UP == 0 {
        return Err(AssertionError::UserNotPresent);
    }
    if flags & FLAG_UV == 0 {
        return Err(AssertionError::UserNotVerified);
    }
    if flags & FLAG_BS != 0 && flags & FLAG_BE == 0 {
        return Err(AssertionError::AuthenticatorData(
            "backed up but not backup eligible",
        ));
    }
    // Attested credential data belongs to registration, not to an assertion.
    if flags & FLAG_AT != 0 {
        return Err(AssertionError::AuthenticatorData(
            "attested credential data in an assertion",
        ));
    }
    // Without the extensions flag nothing may follow the fixed part, so the
    // signed bytes have one reading.
    if flags & FLAG_ED == 0 && !extensions.is_empty() {
        return Err(AssertionError::AuthenticatorData("trailing bytes"));
    }
    if flags & FLAG_ED != 0 && extensions.is_empty() {
        return Err(AssertionError::AuthenticatorData(
            "extensions flag set, none present",
        ));
    }
    Ok((flags, u32::from_be_bytes(*counter)))
}

/// The fixed-width form (r‖s, 32 bytes each) of a DER `ECDSA-Sig-Value`, as
/// WebAuthn sends ES256 signatures. Only strict DER is accepted: one
/// `SEQUENCE` of two positive `INTEGER`s in minimal encoding, with short
/// lengths and nothing after it. Values of zero are refused here; values at
/// or above the group order are refused by the verifier.
#[must_use]
pub fn der_signature_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    let (&tag, rest) = der.split_first()?;
    let (&len, body) = rest.split_first()?;
    if tag != 0x30 || len >= 0x80 || usize::from(len) != body.len() {
        return None;
    }
    let (r, rest) = der_positive_integer(body)?;
    let (s, rest) = der_positive_integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0_u8; 64];
    let (r_out, s_out) = out.split_at_mut(32);
    right_align(r_out, r)?;
    right_align(s_out, s)?;
    Some(out)
}

/// Reads one positive `INTEGER` in minimal DER and returns its magnitude
/// without the sign byte, and the bytes after it.
fn der_positive_integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, rest) = rest.split_first()?;
    if tag != 0x02 || len >= 0x80 {
        return None;
    }
    let (int, rest) = rest.split_at_checked(usize::from(len))?;
    let (&first, tail) = int.split_first()?;
    if first & 0x80 != 0 {
        // Negative.
        return None;
    }
    if first != 0 {
        return Some((int, rest));
    }
    // A leading zero is allowed only to clear the sign bit of the next byte.
    // A lone zero is the value 0, which no valid signature holds.
    let (&second, _) = tail.split_first()?;
    if second & 0x80 == 0 {
        return None;
    }
    Some((tail, rest))
}

fn right_align(out: &mut [u8], magnitude: &[u8]) -> Option<()> {
    let pad = out.len().checked_sub(magnitude.len())?;
    out.get_mut(pad..)?.copy_from_slice(magnitude);
    Some(())
}
