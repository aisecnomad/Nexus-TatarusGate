//! Checking one security event token against what configuration pins.

use std::time::Duration;

use tatarus_core::freshness::FreshnessPolicy;
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::jws::{CompactParts, JwsError, VerifiedCompact, split_compact};
use tatarus_crypto::sha256;

use crate::claims::{
    Claims, EventSubject, HeaderFacts, IdpSubject, IssuerOnly, SubClaim, SubjectError,
    acceptable_jti, parse_object,
};
use crate::config::{Cause, Issuer, IssuerKey, KeySelection, ReceiverConfig};
use crate::event_types::{
    CAEP_SESSION_REVOKED, RISC_ACCOUNT_DISABLED, RISC_ACCOUNT_PURGED, SCIM_DEACTIVATE,
};
use crate::rejection::{DeferReason, Deferral, Rejection};

/// The longest token accepted, in bytes. A security event token is a few
/// hundred bytes of claims and one signature; 16 KiB leaves room for a
/// 4096-bit RSA signature and generous claims, and caps the work an
/// unauthenticated body can cause.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// How far beyond the allowed skew a token's `iat` may be ahead of the
/// receiver's clock and still be deferred rather than refused. A transmitter
/// whose clock is a little fast retries and succeeds; a token from further
/// in the future is refused.
pub const MAX_DEFERRABLE_AHEAD: Duration = Duration::from_secs(5 * 60);

/// How long a transmitter is asked to wait when its token names a `kid` the
/// issuer has not pinned, so that its events survive until the operator
/// pins a rotated key.
pub const KEY_NOT_PINNED_RETRY: Duration = Duration::from_secs(5 * 60);

/// Why a token was not accepted now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// For good: nothing about the token can change.
    Rejected(Rejection),
    /// For now: the transmitter should send the same token again.
    Deferred(Deferral),
}

impl From<Rejection> for Refusal {
    fn from(rejection: Rejection) -> Self {
        Self::Rejected(rejection)
    }
}

/// An event whose token passed every check: signed by a key pinned for its
/// issuer, typed as a security event token, addressed to this receiver,
/// issued inside the window, carrying exactly one event of a type the issuer
/// may send, about a person of an identity provider the issuer may speak for.
#[derive(Debug)]
pub struct VerifiedEvent<'c, S = IdpSubject> {
    issuer: &'c Issuer,
    cause: Cause,
    subject: S,
    jti: String,
    issued_at: UnixMillis,
    event_time: Option<UnixMillis>,
    signed_digest: Sha256Digest,
}

impl<'c, S> VerifiedEvent<'c, S> {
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
    pub fn subject(&self) -> &S {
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

    /// When the event happened at the identity provider, from the payload's
    /// `event_timestamp` (CAEP), if it says so.
    #[must_use]
    pub fn event_time(&self) -> Option<UnixMillis> {
        self.event_time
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

/// Checks a security event token carrying an issuer/subject pair at time `now`.
/// Use [`verify_event`] for a directory-backed SCIM resource identifier.
///
/// The order matters and is fixed. Nothing read before the signature is
/// believed: the unauthenticated `iss` only chooses the issuer, and the
/// unauthenticated `kid` only chooses among that issuer's pinned keys. After
/// the signature, `iss` is read again from the authenticated claims and must
/// be the same.
///
/// # Errors
/// The [`Refusal`] of the first check that fails: a rejection, or a deferral
/// when the token may be accepted later (a `kid` not yet pinned, an `iat` a
/// little ahead of the clock).
pub fn verify<'c>(
    body: &[u8],
    config: &'c ReceiverConfig,
    now: UnixMillis,
) -> Result<VerifiedEvent<'c>, Refusal> {
    verify_with(body, config, now, |subject| match subject {
        EventSubject::Identity(identity) => Ok(identity),
        EventSubject::Scim(_) => Err(Rejection::SubjectFormatNotAccepted),
    })
}

/// Authenticate either an issuer/subject pair or an RFC 9967 resource path.
/// A SCIM path still requires the configured tenant and transmitter's enrolled account mapping.
///
/// # Errors
/// Returns the same signature, profile and configuration refusals as [`verify`].
pub fn verify_event<'c>(
    body: &[u8],
    config: &'c ReceiverConfig,
    now: UnixMillis,
) -> Result<VerifiedEvent<'c, EventSubject>, Refusal> {
    verify_with(body, config, now, Ok)
}

fn verify_with<'c, S>(
    body: &[u8],
    config: &'c ReceiverConfig,
    now: UnixMillis,
    finish: impl FnOnce(EventSubject) -> Result<S, Rejection>,
) -> Result<VerifiedEvent<'c, S>, Refusal> {
    // 1. One canonical compact JWS of bounded length.
    if body.len() > MAX_TOKEN_LEN {
        return Err(Rejection::NotCompact.into());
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
    let key = match issuer.select_key(unverified_header.kid.as_deref()) {
        KeySelection::Key(key) => key,
        KeySelection::KidMissing => return Err(Rejection::KidMissing.into()),
        KeySelection::NotPinned => {
            return Err(Refusal::Deferred(Deferral {
                reason: DeferReason::KeyNotPinned,
                retry_after: KEY_NOT_PINNED_RETRY,
            }));
        }
    };

    // 3. The signature, under the pinned key and its pinned algorithm.
    let verified = verify_signature(&parts, key)?;

    // 4. The authenticated header types the token.
    let header: HeaderFacts = parse_object(verified.header()).ok_or(Rejection::MalformedHeader)?;
    if !header.typed_as_set() {
        return Err(Rejection::NotTyped.into());
    }

    // 5. The authenticated claims.
    let claims: Claims = parse_object(verified.payload()).ok_or(Rejection::MalformedClaims)?;
    if claims.iss.as_deref() != Some(issuer.issuer()) {
        return Err(Rejection::MalformedClaims.into());
    }
    let audiences = claims.aud.ok_or(Rejection::WrongAudience)?;
    if !audiences.iter().any(|aud| aud == config.audience()) {
        return Err(Rejection::WrongAudience.into());
    }
    let jti = claims.jti.ok_or(Rejection::MalformedClaims)?;
    if !acceptable_jti(&jti) {
        return Err(Rejection::MalformedClaims.into());
    }
    let iat = claims.iat.ok_or(Rejection::MalformedClaims)?;
    let issued_at = issued_at(iat, now, issuer.max_age(), config.freshness())?;

    // 6. Exactly one event, of a type the issuer may send, that does not name
    //    its subject a second time.
    let events = claims.events.ok_or(Rejection::MalformedClaims)?;
    let [event] = events.as_slice() else {
        return Err(Rejection::EventCount.into());
    };
    let cause = issuer
        .cause_of(&event.event_type)
        .ok_or(Rejection::EventTypeNotAccepted)?;
    let event_time = match event.event_timestamp {
        Some(seconds) => {
            // `CCA-029`: Zero, negative, or ancient event_timestamp values would narrow a
            // session revocation cutoff below active delegation trees while returning 202.
            if seconds <= 0 {
                return Err(Rejection::MalformedClaims.into());
            }
            let ts = seconds
                .checked_mul(1000)
                .map(UnixMillis)
                .ok_or(Rejection::MalformedClaims)?;
            if ts < issued_at.minus(issuer.max_age()) {
                return Err(Rejection::MalformedClaims.into());
            }
            Some(ts)
        }
        None => None,
    };

    if event.event_type == SCIM_DEACTIVATE && event.nested_sub_id {
        return Err(Rejection::AmbiguousSubject.into());
    }
    let raw = claims.sub_id.ok_or(Rejection::SubjectFormatNotAccepted)?;
    let ssf = matches!(
        event.event_type.as_str(),
        CAEP_SESSION_REVOKED | RISC_ACCOUNT_DISABLED | RISC_ACCOUNT_PURGED
    );
    if let Some(legacy) = &event.legacy_subject
        && (!ssf || !raw.agrees_with(legacy))
    {
        return Err(Rejection::AmbiguousSubject.into());
    }
    if ssf && claims.has_exp {
        return Err(Rejection::MalformedClaims.into());
    }
    if (ssf || event.event_type == SCIM_DEACTIVATE) && claims.sub.is_some() {
        return Err(Rejection::AmbiguousSubject.into());
    }
    let subject_error = |error| match error {
        SubjectError::Format => Rejection::SubjectFormatNotAccepted,
        SubjectError::Malformed => Rejection::MalformedClaims,
    };
    let reference = if event.event_type == SCIM_DEACTIVATE {
        EventSubject::Scim(raw.into_scim().map_err(subject_error)?)
    } else {
        let identity = raw.into_subject().map_err(subject_error)?;
        if let Some(sub) = claims.sub
            && !matches!(sub, SubClaim::Text(value) if value == identity.subject() && identity.issuer() == issuer.issuer())
        {
            return Err(Rejection::AmbiguousSubject.into());
        }
        if !issuer.speaks_for(identity.issuer()) {
            return Err(Rejection::SubjectIssuerNotAllowed.into());
        }
        EventSubject::Identity(identity)
    };
    let subject = finish(reference)?;

    Ok(VerifiedEvent {
        issuer,
        cause,
        subject,
        jti,
        issued_at,
        event_time,
        signed_digest: sha256(parts.signing_input()),
    })
}

fn verify_signature<'p>(
    parts: &'p CompactParts,
    key: &IssuerKey,
) -> Result<VerifiedCompact<'p>, Rejection> {
    key.verify_compact(parts).map_err(|error| match error {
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

/// Checks `iat` (whole seconds) against the issuer's window and the
/// receiver's [`FreshnessPolicy`], and returns it as a time. A token up to
/// [`MAX_DEFERRABLE_AHEAD`] beyond the skew is deferred until the receiver's
/// clock reaches it.
fn issued_at(
    iat: i64,
    now: UnixMillis,
    max_age: Duration,
    freshness: FreshnessPolicy,
) -> Result<UnixMillis, Refusal> {
    let issued = iat
        .checked_mul(1000)
        .map(UnixMillis)
        .ok_or(Rejection::MalformedClaims)?;
    if freshness.is_not_yet_valid(issued, now) {
        let ahead = issued.since(now.plus(freshness.max_skew_ahead()));
        return Err(if ahead <= MAX_DEFERRABLE_AHEAD {
            Refusal::Deferred(Deferral {
                reason: DeferReason::IssuedAhead,
                retry_after: ahead,
            })
        } else {
            Refusal::Rejected(Rejection::IssuedInFuture)
        });
    }
    if issued < now.minus(max_age) {
        return Err(Rejection::Stale.into());
    }
    Ok(issued)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);
    const MINUTE: Duration = Duration::from_secs(60);

    /// A receiver configured with a minute of skew, the most it may be
    /// below [`FreshnessPolicy::MAX_SKEW_AHEAD`].
    fn minute_ahead() -> FreshnessPolicy {
        FreshnessPolicy::new(MINUTE, Duration::ZERO).unwrap()
    }

    fn deferred(ahead_secs: u64) -> Result<UnixMillis, Refusal> {
        Err(Refusal::Deferred(Deferral {
            reason: DeferReason::IssuedAhead,
            retry_after: Duration::from_secs(ahead_secs),
        }))
    }

    #[test]
    fn the_window_is_closed_at_both_ends() {
        let now = UnixMillis::from_secs(1_800_000_000);
        let at = |secs: i64| issued_at(secs, now, HOUR, minute_ahead());
        assert_eq!(at(1_800_000_000), Ok(now));
        assert!(at(1_800_000_000 + 60).is_ok());
        assert!(at(1_800_000_000 - 3600).is_ok());
        assert_eq!(at(1_800_000_000 - 3601), Err(Rejection::Stale.into()));
        assert_eq!(at(i64::MAX), Err(Rejection::MalformedClaims.into()));
        assert_eq!(at(i64::MIN), Err(Rejection::MalformedClaims.into()));
        assert_eq!(at(-1), Err(Rejection::Stale.into()));
    }

    #[test]
    fn a_token_a_little_ahead_is_deferred_and_one_far_ahead_is_refused() {
        let now = UnixMillis::from_secs(1_800_000_000);
        let at = |secs: i64| issued_at(secs, now, HOUR, minute_ahead());
        assert_eq!(at(1_800_000_000 + 61), deferred(1));
        assert_eq!(at(1_800_000_000 + 60 + 300), deferred(300));
        assert_eq!(
            at(1_800_000_000 + 60 + 301),
            Err(Rejection::IssuedInFuture.into())
        );
    }

    #[test]
    fn the_default_skew_is_the_outside_party_rule() {
        let now = UnixMillis::from_secs(1_800_000_000);
        let at = |secs: i64| issued_at(secs, now, HOUR, FreshnessPolicy::OUTSIDE_PARTY);
        assert_eq!(
            crate::config::DEFAULT_FUTURE_SKEW,
            FreshnessPolicy::OUTSIDE_PARTY.max_skew_ahead()
        );
        assert!(at(1_800_000_000 + 30).is_ok());
        assert_eq!(at(1_800_000_000 + 31), deferred(1));
        assert_eq!(at(1_800_000_000 + 30 + 300), deferred(300));
        assert_eq!(
            at(1_800_000_000 + 30 + 301),
            Err(Rejection::IssuedInFuture.into())
        );
    }
}
