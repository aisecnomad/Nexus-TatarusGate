//! Checking one security event token against what configuration pins.

use std::time::Duration;

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::jws::{
    CompactParts, JwsError, VerifiedCompact, split_compact, verify_compact_pinned,
    verify_compact_rs256_pinned,
};
use tatarus_crypto::sha256;

use crate::claims::{
    Claims, HeaderFacts, IdpSubject, IssuerOnly, SubjectError, acceptable_jti, parse_object,
};
use crate::config::{Cause, Issuer, IssuerKey, ReceiverConfig};
use crate::rejection::Rejection;

/// The longest token accepted, in bytes. A security event token is a few
/// hundred bytes of claims and one signature; 16 KiB leaves room for a
/// 4096-bit RSA signature and generous claims, and caps the work an
/// unauthenticated body can cause.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// An event whose token passed every check: signed by a key pinned for its
/// issuer, typed as a security event token, addressed to this receiver,
/// issued inside the window, carrying exactly one event of a type the issuer
/// may send, about a person of an identity provider the issuer may speak for.
#[derive(Debug)]
pub struct VerifiedEvent<'c> {
    issuer: &'c Issuer,
    cause: Cause,
    subject: IdpSubject,
    jti: String,
    issued_at: UnixMillis,
    signed_digest: Sha256Digest,
}

impl<'c> VerifiedEvent<'c> {
    /// The issuer, as configuration pins it.
    #[must_use]
    pub fn issuer(&self) -> &'c Issuer {
        self.issuer
    }

    /// What the event records.
    #[must_use]
    pub fn cause(&self) -> Cause {
        self.cause
    }

    /// The person the event is about.
    #[must_use]
    pub fn subject(&self) -> &IdpSubject {
        &self.subject
    }

    /// The token's `jti`.
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// The token's `iat`.
    #[must_use]
    pub fn issued_at(&self) -> UnixMillis {
        self.issued_at
    }

    /// The SHA-256 digest of the bytes the signature covers: the header
    /// segment, the dot and the payload segment, as they arrived. The
    /// signature is not part of it, so an ES256 token and its second
    /// spelling (an ECDSA signature `(r, n - s)` also verifies) have one
    /// digest.
    #[must_use]
    pub fn signed_digest(&self) -> Sha256Digest {
        self.signed_digest
    }
}

/// Checks `body` as a security event token at time `now`.
///
/// The order matters and is fixed. Nothing read before the signature is
/// believed: the unauthenticated `iss` only chooses the issuer, and the
/// unauthenticated `kid` only chooses among that issuer's pinned keys. After
/// the signature, `iss` is read again from the authenticated claims and must
/// be the same.
///
/// # Errors
/// Returns the [`Rejection`] of the first check that fails.
pub fn verify<'c>(
    body: &[u8],
    config: &'c ReceiverConfig,
    now: UnixMillis,
) -> Result<VerifiedEvent<'c>, Rejection> {
    // 1. One canonical compact JWS of bounded length.
    if body.len() > MAX_TOKEN_LEN {
        return Err(Rejection::NotCompact);
    }
    let text = std::str::from_utf8(body).map_err(|_| Rejection::NotCompact)?;
    let parts = split_compact(text, MAX_TOKEN_LEN).map_err(|_| Rejection::NotCompact)?;

    // 2. The unauthenticated issuer and key identifier choose a pinned key.
    let unverified_header: HeaderFacts =
        parse_object(parts.unverified_header()).ok_or(Rejection::MalformedHeader)?;
    let unverified_iss = parse_object::<IssuerOnly>(parts.unverified_payload())
        .ok_or(Rejection::MalformedClaims)?
        .iss
        .ok_or(Rejection::MalformedClaims)?;
    let issuer = config
        .issuer(&unverified_iss)
        .ok_or(Rejection::UnknownIssuer)?;
    let key = issuer
        .select_key(unverified_header.kid.as_deref())
        .ok_or(Rejection::UnknownKey)?;

    // 3. The signature, under the pinned key and its pinned algorithm.
    let verified = verify_signature(&parts, key)?;

    // 4. The authenticated header types the token.
    let header: HeaderFacts = parse_object(verified.header()).ok_or(Rejection::MalformedHeader)?;
    if !header.typed_as_set() {
        return Err(Rejection::NotTyped);
    }

    // 5. The authenticated claims.
    let claims: Claims = parse_object(verified.payload()).ok_or(Rejection::MalformedClaims)?;
    if claims.iss.as_deref() != Some(issuer.issuer()) {
        return Err(Rejection::MalformedClaims);
    }
    let audiences = claims.aud.ok_or(Rejection::WrongAudience)?;
    if !audiences.iter().any(|aud| aud == config.audience()) {
        return Err(Rejection::WrongAudience);
    }
    let jti = claims.jti.ok_or(Rejection::MalformedClaims)?;
    if !acceptable_jti(&jti) {
        return Err(Rejection::MalformedClaims);
    }
    let iat = claims.iat.ok_or(Rejection::MalformedClaims)?;
    let issued_at = issued_at(iat, now, issuer.max_age(), config.future_skew())?;

    // 6. Exactly one event, of a type the issuer may send, that does not name
    //    its subject a second time.
    let events = claims.events.ok_or(Rejection::MalformedClaims)?;
    let [event] = events.as_slice() else {
        return Err(Rejection::EventCount);
    };
    let cause = issuer
        .cause_of(&event.event_type)
        .ok_or(Rejection::EventTypeNotAccepted)?;
    if event.names_subject || claims.sub {
        return Err(Rejection::AmbiguousSubject);
    }

    // 7. The person, named by an identity provider the issuer speaks for.
    let subject = claims
        .sub_id
        .ok_or(Rejection::SubjectFormatNotAccepted)?
        .into_subject()
        .map_err(|error| match error {
            SubjectError::Format => Rejection::SubjectFormatNotAccepted,
            SubjectError::Malformed => Rejection::MalformedClaims,
        })?;
    if !issuer.speaks_for(subject.issuer()) {
        return Err(Rejection::SubjectIssuerNotAllowed);
    }

    Ok(VerifiedEvent {
        issuer,
        cause,
        subject,
        jti,
        issued_at,
        signed_digest: sha256(signing_input(&parts)),
    })
}

fn verify_signature<'p>(
    parts: &'p CompactParts,
    key: &IssuerKey,
) -> Result<VerifiedCompact<'p>, Rejection> {
    let result = match key {
        IssuerKey::Rs256(key) => verify_compact_rs256_pinned(parts, key),
        IssuerKey::Es256(key) => verify_compact_pinned(parts, key),
    };
    result.map_err(|error| match error {
        JwsError::AlgMismatch => Rejection::AlgorithmNotPinned,
        JwsError::Critical => Rejection::CriticalHeader,
        JwsError::Header => Rejection::MalformedHeader,
        JwsError::Signature(_)
        | JwsError::TooLong
        | JwsError::SegmentCount
        | JwsError::EmptySegment
        | JwsError::Encoding
        | JwsError::Sign(_) => Rejection::BadSignature,
    })
}

/// The bytes the signature covers.
fn signing_input(parts: &CompactParts) -> &[u8] {
    parts.signing_input()
}

/// Checks `iat` (whole seconds) against the issuer's window and the allowed
/// skew, and returns it as a time.
fn issued_at(
    iat: i64,
    now: UnixMillis,
    max_age: Duration,
    future_skew: Duration,
) -> Result<UnixMillis, Rejection> {
    let issued = iat
        .checked_mul(1000)
        .map(UnixMillis)
        .ok_or(Rejection::MalformedClaims)?;
    if issued > now.plus(future_skew) {
        return Err(Rejection::IssuedInFuture);
    }
    if issued < now.minus(max_age) {
        return Err(Rejection::Stale);
    }
    Ok(issued)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn the_window_is_closed_at_both_ends() {
        let now = UnixMillis::from_secs(1_800_000_000);
        let at = |secs: i64| issued_at(secs, now, HOUR, MINUTE);
        assert_eq!(at(1_800_000_000), Ok(now));
        assert!(at(1_800_000_000 + 60).is_ok());
        assert_eq!(at(1_800_000_000 + 61), Err(Rejection::IssuedInFuture));
        assert!(at(1_800_000_000 - 3600).is_ok());
        assert_eq!(at(1_800_000_000 - 3601), Err(Rejection::Stale));
        assert_eq!(at(i64::MAX), Err(Rejection::MalformedClaims));
        assert_eq!(at(i64::MIN), Err(Rejection::MalformedClaims));
        assert_eq!(at(-1), Err(Rejection::Stale));
    }
}
