//! Why an event was refused, and how the refusal is reported to the
//! transmitter.

use std::fmt;

/// The error codes of RFC 8935 section 2.4, the value of the `err` member of
/// a `400` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The request body cannot be read as a security event token, or the
    /// event in it does not conform to its definition.
    InvalidRequest,
    /// A key used to sign the token is not acceptable to this receiver.
    InvalidKey,
    /// The token's issuer is not one this receiver accepts.
    InvalidIssuer,
    /// The token's audience does not name this receiver.
    InvalidAudience,
    /// The transmitter is not authorised to send this token to this
    /// receiver.
    AccessDenied,
}

impl ErrorCode {
    /// The code as it appears in the `err` member.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidKey => "invalid_key",
            Self::InvalidIssuer => "invalid_issuer",
            Self::InvalidAudience => "invalid_audience",
            Self::AccessDenied => "access_denied",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a token was refused. A refused token writes nothing.
///
/// Every variant has a fixed description that never quotes the token, so a
/// refusal is safe to return to the transmitter and to log: a token carries
/// an identity provider's subject, which is personal data, and a crafted one
/// could carry text meant for whoever reads the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Rejection {
    /// The body is not a compact JWS in its one canonical spelling, or is not
    /// UTF-8, or is longer than the limit.
    #[error("the body is not a security event token in compact form")]
    NotCompact,
    /// The header is not one JSON object, or names `kid` or `typ` twice or
    /// with a value that is not a string.
    #[error("the token header is not well-formed")]
    MalformedHeader,
    /// The claims are not one JSON object of the shape RFC 8417 gives a
    /// security event token: a required claim is missing, a claim has the
    /// wrong type or appears twice, or a value is outside its limits.
    #[error("the token claims are not well-formed")]
    MalformedClaims,
    /// The authenticated header does not type the token as a security event
    /// token (`typ` `secevent+jwt`), so it could be another kind of JWT that
    /// the same key signs.
    #[error("the token is not typed as a security event token")]
    NotTyped,
    /// No issuer with this `iss` is pinned in configuration.
    #[error("the issuer is not one this receiver accepts")]
    UnknownIssuer,
    /// The issuer pins several keys and the header names none. (A `kid` the
    /// issuer has not pinned is not refused but deferred: see
    /// [`Deferral`](crate::Deferral).)
    #[error("the issuer pins several keys and the token names none")]
    KidMissing,
    /// The signature does not verify under the pinned key.
    #[error("the signature does not verify under the key pinned for the issuer")]
    BadSignature,
    /// The authenticated header names an algorithm other than the pinned
    /// key's.
    #[error("the token header does not name the algorithm pinned for the key")]
    AlgorithmNotPinned,
    /// The authenticated header lists critical extensions, none of which this
    /// receiver understands.
    #[error("the token header lists critical extensions")]
    CriticalHeader,
    /// The audience does not name this receiver.
    #[error("the token is not addressed to this receiver")]
    WrongAudience,
    /// The token was issued longer ago than the issuer's window allows.
    #[error("the token was issued too long ago")]
    Stale,
    /// The token was issued further in the future than clock skew and the
    /// deferrable margin together explain. (A token just ahead of the
    /// receiver's clock is deferred, not refused.)
    #[error("the token was issued in the future")]
    IssuedInFuture,
    /// The token does not carry exactly one event.
    #[error("the token does not carry exactly one event")]
    EventCount,
    /// The event's type is not one configured for this issuer.
    #[error("the event type is not accepted from this issuer")]
    EventTypeNotAccepted,
    /// The event payload names a subject of its own, beside the token's
    /// `sub_id`. Two places that name the subject can disagree.
    #[error("the event names its subject in more than one place")]
    AmbiguousSubject,
    /// The subject is not an `iss_sub` identifier (RFC 9493), or a complex
    /// subject whose `user` is one.
    #[error("the subject identifier format is not accepted")]
    SubjectFormatNotAccepted,
    /// The subject's issuer is not one this transmitter is pinned to speak
    /// for.
    #[error("the transmitter may not name subjects of this issuer")]
    SubjectIssuerNotAllowed,
    /// The SCIM resource path is not enrolled for this tenant and transmitter.
    #[error("the SCIM subject is not enrolled for this transmitter")]
    SubjectNotEnrolled,
}

impl Rejection {
    /// The RFC 8935 error code reported for this refusal.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::UnknownIssuer => ErrorCode::InvalidIssuer,
            Self::KidMissing | Self::BadSignature | Self::AlgorithmNotPinned => {
                ErrorCode::InvalidKey
            }
            Self::WrongAudience => ErrorCode::InvalidAudience,
            Self::SubjectIssuerNotAllowed => ErrorCode::AccessDenied,
            Self::NotCompact
            | Self::MalformedHeader
            | Self::MalformedClaims
            | Self::NotTyped
            | Self::CriticalHeader
            | Self::Stale
            | Self::IssuedInFuture
            | Self::EventCount
            | Self::EventTypeNotAccepted
            | Self::AmbiguousSubject
            | Self::SubjectFormatNotAccepted
            | Self::SubjectNotEnrolled => ErrorCode::InvalidRequest,
        }
    }

    /// The fixed text of the `description` member.
    #[must_use]
    pub fn description(self) -> String {
        self.to_string()
    }

    /// Every refusal, for code and tests that must cover all of them.
    pub const ALL: [Self; 18] = [
        Self::NotCompact,
        Self::MalformedHeader,
        Self::MalformedClaims,
        Self::NotTyped,
        Self::UnknownIssuer,
        Self::KidMissing,
        Self::BadSignature,
        Self::AlgorithmNotPinned,
        Self::CriticalHeader,
        Self::WrongAudience,
        Self::Stale,
        Self::IssuedInFuture,
        Self::EventCount,
        Self::EventTypeNotAccepted,
        Self::AmbiguousSubject,
        Self::SubjectFormatNotAccepted,
        Self::SubjectIssuerNotAllowed,
        Self::SubjectNotEnrolled,
    ];
}

/// Why a token was not accepted yet. A deferral writes nothing and is
/// answered `503` with `Retry-After`, so the transmitter sends the same token
/// again: unlike a [`Rejection`], nothing about the token is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeferReason {
    /// The token's `iat` is a little ahead of the receiver's clock.
    IssuedAhead,
    /// The token names a `kid` the issuer has not pinned: a key rotation the
    /// configuration has not caught up with, or a forgery. Nothing about the
    /// token is believed. The operator is alerted to pin the key or to look
    /// into the issuer.
    KeyNotPinned,
    /// The issuer has used its write budget for now
    /// ([`IssuerSpec::writes_per_minute`](crate::IssuerSpec::writes_per_minute)).
    /// A mass revocation is slowed, not lost; a stolen issuer key cannot fill
    /// the list faster.
    WriteBudget,
}

impl DeferReason {
    /// A stable name for logs and alerts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssuedAhead => "issued_ahead",
            Self::KeyNotPinned => "key_not_pinned",
            Self::WriteBudget => "write_budget",
        }
    }
}

/// A token deferred, and how long the transmitter should wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Deferral {
    /// Why.
    pub reason: DeferReason,
    /// How long until the same token may be accepted.
    pub retry_after: std::time::Duration,
}
