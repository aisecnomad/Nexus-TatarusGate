//! Compact JWS for RFC 9068 access tokens, with pinned keys and algorithms.
//!
//! Spec: *Delegation*, "Per-issuer alg + keys pinned; refuse other
//! alg/symmetric/none; refuse typ != at+jwt". Algorithm confusion is closed
//! by construction: the verifier never takes the algorithm from the token.
//! It looks up `(iss, kid)` in a pinned set, and the header's `alg` must name
//! exactly the algorithm pinned with that key. Header parameters that let a
//! token nominate its own key (`jwk`, `jku`, `x5u`, `x5c`, `x5t`) or extend
//! processing (`crit`) are refused; the verifier never follows a key URL.
//!
//! Verification order: size check, segment split, header decode and checks,
//! payload decode (strict parser, so duplicate claims are refused before
//! anything reads them), key lookup, signature, then claim validation.

use std::collections::HashMap;

use tatarus_canon::{Limits, Object, Value, canonical_bytes, parse};
use tatarus_crypto::{Es256PublicKey, Es256Signer, Sha256Digest, sha256};

use crate::b64;
use crate::claims::DelegationClaims;
use crate::error::{MintError, VerifyError};

/// Largest accepted token, in bytes. A delegation token with a full actor
/// chain is well under 2 KiB.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;

/// Default allowed clock skew, seconds.
pub const DEFAULT_SKEW_SECS: u64 = 5;

/// Signature algorithms a key may be pinned to. `RS256` for legacy backends
/// is in the specification but not yet implemented, so it cannot be pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// ECDSA P-256 with SHA-256, fixed-width signature (RFC 7518 §3.4).
    Es256,
}

impl Alg {
    /// JOSE name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
        }
    }
}

/// A pinned verification key with its algorithm and validity window
/// (Token Service working keys are valid for 12 hours).
#[derive(Debug, Clone)]
pub struct PinnedKey {
    /// The only algorithm this key verifies.
    pub alg: Alg,
    /// The public key.
    pub key: Es256PublicKey,
    /// First second the key is valid.
    pub not_before: u64,
    /// First second the key is no longer valid.
    pub not_after: u64,
}

/// The pinned verification keys, by `(iss, kid)`.
#[derive(Debug, Clone, Default)]
pub struct IssuerKeys {
    keys: HashMap<(String, String), PinnedKey>,
}

impl IssuerKeys {
    /// An empty set: verifies nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a key. Returns `false`, changing nothing, when `(iss, kid)` is
    /// already pinned: a key id is never silently re-bound to another key.
    pub fn pin(&mut self, iss: &str, kid: &str, key: PinnedKey) -> bool {
        let id = (iss.to_owned(), kid.to_owned());
        if self.keys.contains_key(&id) {
            return false;
        }
        self.keys.insert(id, key);
        true
    }

    /// Removes a key (revoked working key).
    pub fn unpin(&mut self, iss: &str, kid: &str) -> bool {
        self.keys
            .remove(&(iss.to_owned(), kid.to_owned()))
            .is_some()
    }

    fn get(&self, iss: &str, kid: &str) -> Option<&PinnedKey> {
        self.keys.get(&(iss.to_owned(), kid.to_owned()))
    }
}

/// What the verifier expects beyond the profile.
#[derive(Debug, Clone)]
pub struct VerifyPolicy {
    /// The audience this verifier serves. A gateway always sets it to its own
    /// audience. `None` is for the Token Service verifying a parent token in
    /// an exchange, where rule 2 checks the caller against the audience.
    pub audience: Option<String>,
    /// Allowed clock skew in each direction, seconds.
    pub skew_secs: u64,
}

impl VerifyPolicy {
    /// A gateway's policy: its own audience and the default skew.
    #[must_use]
    pub fn for_audience(audience: &str) -> Self {
        Self {
            audience: Some(audience.to_owned()),
            skew_secs: DEFAULT_SKEW_SECS,
        }
    }

    /// The Token Service's policy for parent tokens in an exchange.
    #[must_use]
    pub fn for_exchange() -> Self {
        Self {
            audience: None,
            skew_secs: DEFAULT_SKEW_SECS,
        }
    }
}

/// A token that passed [`verify`]. Only this crate can construct one.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    claims: DelegationClaims,
    kid: String,
    digest: Sha256Digest,
}

impl VerifiedToken {
    /// The validated claims.
    #[must_use]
    pub fn claims(&self) -> &DelegationClaims {
        &self.claims
    }

    /// The key id that verified it.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// SHA-256 of the token text: the "presented token hash" for
    /// request-bound proofs and receipts (the token itself is never logged).
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }
}

const FORBIDDEN_HEADERS: [&str; 7] = ["crit", "jku", "x5u", "jwk", "x5c", "x5t", "x5t#S256"];

fn decode_json_segment(segment: &str) -> Result<Object, VerifyError> {
    let bytes = b64::decode(segment).ok_or(VerifyError::Malformed)?;
    match parse(&bytes, &Limits::CONTROL) {
        Ok(Value::Object(o)) => Ok(o),
        Ok(_) | Err(_) => Err(VerifyError::BadJson),
    }
}

fn is_access_token_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case("at+jwt") || typ.eq_ignore_ascii_case("application/at+jwt")
}

/// Checks the header and returns `(alg, kid)`.
fn check_header(header: &Object) -> Result<(String, String), VerifyError> {
    for name in header.keys() {
        if FORBIDDEN_HEADERS.contains(&name) {
            return Err(VerifyError::ForbiddenHeader);
        }
        if !matches!(name, "alg" | "typ" | "kid") {
            return Err(VerifyError::UnknownHeader);
        }
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(VerifyError::Malformed)?;
    if alg.eq_ignore_ascii_case("none")
        || alg.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("HS"))
    {
        return Err(VerifyError::AlgRefused);
    }
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(VerifyError::TypRefused)?;
    if !is_access_token_typ(typ) {
        return Err(VerifyError::TypRefused);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .ok_or(VerifyError::Malformed)?;
    if kid.is_empty() || kid.len() > 256 {
        return Err(VerifyError::Malformed);
    }
    Ok((alg.to_owned(), kid.to_owned()))
}

/// Verifies a compact token and validates its claims at `now`.
///
/// # Errors
/// [`VerifyError`]; every variant means HTTP 401.
pub fn verify(
    token: &str,
    keys: &IssuerKeys,
    policy: &VerifyPolicy,
    now: u64,
) -> Result<VerifiedToken, VerifyError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(VerifyError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Malformed);
    };

    let (alg, kid) = check_header(&decode_json_segment(header_b64)?)?;
    let payload = decode_json_segment(payload_b64)?;

    // `iss` selects the key set before the signature is checked; the value is
    // only used as a lookup key and is re-validated with the other claims.
    let iss = match payload.get("iss") {
        None => return Err(VerifyError::MissingClaim),
        Some(v) => v.as_str().ok_or(VerifyError::BadClaim)?,
    };
    let pinned = keys.get(iss, &kid).ok_or(VerifyError::UnknownKey)?;
    if alg != pinned.alg.name() {
        return Err(VerifyError::AlgNotPinned);
    }
    if now < pinned.not_before || now >= pinned.not_after {
        return Err(VerifyError::KeyNotValid);
    }
    let signature = b64::decode(sig_b64).ok_or(VerifyError::Malformed)?;
    let signing_input_len = header_b64
        .len()
        .saturating_add(1)
        .saturating_add(payload_b64.len());
    let signing_input = token
        .get(..signing_input_len)
        .ok_or(VerifyError::Malformed)?;
    pinned
        .key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    let claims = DelegationClaims::from_object(&payload)?;
    claims.check_times(now, policy.skew_secs)?;
    if let Some(expected) = &policy.audience {
        if &claims.aud != expected {
            return Err(VerifyError::WrongAudience);
        }
    }
    Ok(VerifiedToken {
        claims,
        kid,
        digest: sha256(token.as_bytes()),
    })
}

/// Signs `claims` as a compact `at+jwt` with `kid`.
///
/// The claims are first round-tripped through the same validation
/// [`verify`] applies, so the Token Service cannot mint a token its gateways
/// would refuse. Header and payload are RFC 8785 canonical JSON.
///
/// # Errors
/// [`MintError::InvalidClaims`] or [`MintError::Signing`].
pub fn mint(
    claims: &DelegationClaims,
    kid: &str,
    signer: &Es256Signer,
) -> Result<String, MintError> {
    let payload = claims.to_object();
    let reparsed = DelegationClaims::from_object(&payload).map_err(MintError::InvalidClaims)?;
    if &reparsed != claims {
        return Err(MintError::InvalidClaims(VerifyError::BadClaim));
    }
    let header = Object::from_pairs([
        ("alg", Value::from(Alg::Es256.name())),
        ("kid", Value::from(kid)),
        ("typ", Value::from("at+jwt")),
    ])
    .map_err(|_| MintError::Signing)?;
    check_header(&header).map_err(MintError::InvalidClaims)?;

    let header_json = canonical_bytes(&Value::Object(header)).map_err(|_| MintError::Signing)?;
    let payload_json = canonical_bytes(&Value::Object(payload)).map_err(|_| MintError::Signing)?;
    let mut token = b64::encode(&header_json);
    token.push('.');
    token.push_str(&b64::encode(&payload_json));
    let signature = signer
        .sign(token.as_bytes())
        .map_err(|_| MintError::Signing)?;
    token.push('.');
    token.push_str(&b64::encode(&signature));
    if token.len() > MAX_TOKEN_BYTES {
        return Err(MintError::InvalidClaims(VerifyError::Malformed));
    }
    Ok(token)
}

/// Builds a compact token from raw header and payload JSON, signed with
/// `signer`. For conformance tests that need tokens [`mint`] would refuse.
#[doc(hidden)]
pub fn sign_raw_for_tests(header_json: &[u8], payload_json: &[u8], signer: &Es256Signer) -> String {
    let mut token = b64::encode(header_json);
    token.push('.');
    token.push_str(&b64::encode(payload_json));
    let signature = signer.sign(token.as_bytes()).unwrap_or_default();
    token.push('.');
    token.push_str(&b64::encode(&signature));
    token
}
