//! A DPoP proof (RFC 9449): the JWT a client signs for each request with
//! the key its token is bound to.
//!
//! The checks, after RFC 9449 section 4.3: one compact JWS of at most 8 KiB;
//! `typ` `dpop+jwt`; `jwk` a public P-256 or Ed25519 key (no private member,
//! no other key type) whose algorithm the header's `alg` names, and under
//! which the signature verifies; `jti`, `htm`, `htu` and `iat` present; `htm`
//! the request's method; `htu` the configured endpoint, compared in RFC 3986
//! normal form and ignoring query and fragment; `iat` at most
//! [`PROOF_MAX_AGE`](tatarus_core::limits::implementation::PROOF_MAX_AGE) old and at most
//! [`MAX_PROOF_AHEAD`] ahead of the clock; and
//! `ath` the SHA-256 of the access token presented with it. The replay check
//! on `jti` is the caller's, after these, so that a forged proof never takes
//! a place in the replay store.
//!
//! The key comes from the proof itself: that is what a DPoP proof is. It
//! proves possession of a key, and binding that key to anything (a token's
//! `cnf`, a session) is the gate's job.

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use tatarus_core::limits::implementation::PROOF_MAX_AGE;
use tatarus_core::{KeyId, UnixMillis};
use tatarus_crypto::jws::{JwsError, split_compact, verify_compact_pinned};
use tatarus_crypto::{PublicKey, b64url_encode, constant_time_eq, sha256};

use crate::json::{numeric_date_member, parse_object, string_member};
use crate::uri::HttpsUri;

/// The longest proof read, in bytes.
pub const MAX_PROOF_LEN: usize = 8 * 1024;

/// The longest `jti` accepted, in bytes.
pub const MAX_PROOF_JTI_LEN: usize = 256;

/// How far a proof's `iat` may be ahead of the clock. A proof may be up to
/// [`PROOF_MAX_AGE`] old, but only this much from the future: a proof dated
/// ahead stays acceptable for longer, and the replay cache must refuse, after
/// a restart, every proof that a lost copy could have accepted, which is
/// every proof dated less than this after the restart.
pub const MAX_PROOF_AHEAD: Duration = Duration::from_secs(10);

/// Why a proof was refused. Each is answered with `invalid_dpop_proof`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProofRefusal {
    /// Not one canonical compact JWS of at most 8 KiB.
    #[error("the DPoP proof is not a compact JWS")]
    NotCompact,
    /// The header is not an object with `jwk` once, as a public P-256 or
    /// Ed25519 key, and `typ` at most once as a string.
    #[error("the DPoP proof header is not well-formed")]
    MalformedHeader,
    /// `typ` is not `dpop+jwt`.
    #[error("the DPoP proof is not typed dpop+jwt")]
    NotTyped,
    /// The signature does not verify under the proof's own key, the header
    /// names another algorithm, or it lists critical extensions.
    #[error("the DPoP proof's signature does not verify under its key")]
    BadSignature,
    /// The claims are not an object with `jti`, `htm`, `htu` and `iat` once
    /// each with their types, or `jti` is empty, too long or holds a control
    /// character.
    #[error("the DPoP proof's claims are not well-formed")]
    MalformedClaims,
    /// `htm` is not the request's method.
    #[error("the DPoP proof was made for another method")]
    WrongMethod,
    /// `htu` is not this endpoint.
    #[error("the DPoP proof was made for another URI")]
    WrongUri,
    /// `iat` is too far from the clock.
    #[error("the DPoP proof was not made within the allowed time")]
    OutOfWindow,
    /// `ath` is missing, or is not the hash of the presented token.
    #[error("the DPoP proof is not bound to the presented access token")]
    WrongTokenHash,
}

/// What the gate asks of a proof.
#[derive(Clone, Copy)]
pub struct ProofRequest<'a> {
    /// The request's method, as received (`GET`, `POST`).
    pub method: &'a str,
    /// The configured URI of the endpoint the request reached.
    pub endpoint: &'a HttpsUri,
    /// The access token presented with the proof.
    pub access_token: &'a str,
}

impl fmt::Debug for ProofRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The access token is a credential: its length only.
        f.debug_struct("ProofRequest")
            .field("method", &self.method)
            .field("endpoint", &self.endpoint)
            .field("access_token_len", &self.access_token.len())
            .finish()
    }
}

/// A proof that passed every check except the replay check.
pub struct VerifiedProof {
    key: PublicKey,
    jti: String,
    issued_at: UnixMillis,
}

impl VerifiedProof {
    /// The key the proof was made with.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The key's RFC 7638 thumbprint: the value a token's `cnf.jkt` names.
    #[must_use]
    pub fn thumbprint(&self) -> KeyId {
        self.key.key_id()
    }

    /// The proof's `jti`.
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// The proof's `iat`.
    #[must_use]
    pub fn issued_at(&self) -> UnixMillis {
        self.issued_at
    }
}

impl fmt::Debug for VerifiedProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedProof")
            .field("thumbprint", &self.key.key_id().as_str())
            .field("issued_at", &self.issued_at)
            .finish_non_exhaustive()
    }
}

fn key_member<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PublicKey>, D::Error> {
    PublicKey::deserialize(deserializer).map(Some)
}

/// The header members read: the key, strictly (as `PublicKey::from_jwk`),
/// and the type. `alg` and `crit` are the pinned verifier's.
#[derive(Deserialize)]
struct ProofHeader {
    #[serde(default, deserialize_with = "key_member")]
    jwk: Option<PublicKey>,
    #[serde(default, deserialize_with = "string_member")]
    typ: Option<String>,
}

#[derive(Deserialize)]
struct ProofClaims {
    #[serde(default, deserialize_with = "string_member")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    htm: Option<String>,
    #[serde(default, deserialize_with = "string_member")]
    htu: Option<String>,
    #[serde(default, deserialize_with = "numeric_date_member")]
    iat: Option<i64>,
    #[serde(default, deserialize_with = "string_member")]
    ath: Option<String>,
}

fn typed_as_dpop(typ: Option<&str>) -> bool {
    typ.is_some_and(|typ| {
        typ.eq_ignore_ascii_case("dpop+jwt") || typ.eq_ignore_ascii_case("application/dpop+jwt")
    })
}

/// The `ath` value for an access token: the unpadded base64url of the
/// SHA-256 of its ASCII text (RFC 9449 section 4.2).
#[must_use]
pub fn token_hash(access_token: &str) -> String {
    b64url_encode(sha256(access_token.as_bytes()).as_bytes())
}

/// Checks `proof` for `request` at time `now`.
///
/// # Errors
/// The [`ProofRefusal`] of the first check that fails.
pub fn verify_proof(
    proof: &str,
    request: &ProofRequest<'_>,
    now: UnixMillis,
) -> Result<VerifiedProof, ProofRefusal> {
    if proof.len() > MAX_PROOF_LEN {
        return Err(ProofRefusal::NotCompact);
    }
    let parts = split_compact(proof, MAX_PROOF_LEN).map_err(|_| ProofRefusal::NotCompact)?;
    let header: ProofHeader =
        parse_object(parts.unverified_header()).ok_or(ProofRefusal::MalformedHeader)?;
    let key = header.jwk.ok_or(ProofRefusal::MalformedHeader)?;
    let verified = verify_compact_pinned(&parts, &key).map_err(|error| match error {
        JwsError::Header => ProofRefusal::MalformedHeader,
        JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Signature(_)
        | JwsError::AlgMismatch
        | JwsError::Critical
        | JwsError::Sign(_) => ProofRefusal::BadSignature,
    })?;
    // The same bytes, now authenticated: read the type from them.
    let header: ProofHeader =
        parse_object(verified.header()).ok_or(ProofRefusal::MalformedHeader)?;
    if !typed_as_dpop(header.typ.as_deref()) {
        return Err(ProofRefusal::NotTyped);
    }
    let claims: ProofClaims =
        parse_object(verified.payload()).ok_or(ProofRefusal::MalformedClaims)?;
    let (Some(jti), Some(htm), Some(htu), Some(iat)) =
        (claims.jti, claims.htm, claims.htu, claims.iat)
    else {
        return Err(ProofRefusal::MalformedClaims);
    };
    if jti.is_empty() || jti.len() > MAX_PROOF_JTI_LEN || jti.chars().any(char::is_control) {
        return Err(ProofRefusal::MalformedClaims);
    }
    if htm != request.method {
        return Err(ProofRefusal::WrongMethod);
    }
    let named = HttpsUri::parse_ignoring_query(&htu).map_err(|_| ProofRefusal::WrongUri)?;
    if &named != request.endpoint {
        return Err(ProofRefusal::WrongUri);
    }
    // A NumericDate is within 2^53 seconds, so its milliseconds do not
    // saturate.
    let issued_at = UnixMillis::from_secs(iat);
    if issued_at > now.plus(MAX_PROOF_AHEAD) || issued_at < now.minus(PROOF_MAX_AGE) {
        return Err(ProofRefusal::OutOfWindow);
    }
    let expected_ath = token_hash(request.access_token);
    if !claims
        .ath
        .as_deref()
        .is_some_and(|presented| constant_time_eq(presented.as_bytes(), expected_ath.as_bytes()))
    {
        return Err(ProofRefusal::WrongTokenHash);
    }
    Ok(VerifiedProof {
        key,
        jti,
        issued_at,
    })
}
