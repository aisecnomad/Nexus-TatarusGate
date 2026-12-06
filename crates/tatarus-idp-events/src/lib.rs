//! The identity-provider event receiver: `POST /v1/revocations/idp-events`.
//!
//! A terminated employee's eight-hour delegation tree must not keep running,
//! and the gateway must not depend on being told (specification, *Session
//! revocation from the IdP*). Three signals end a user's trees: an event the
//! identity provider pushes, a poll of the session, and expiry. This crate is
//! the first signal. It receives security event tokens (RFC 8417) pushed over
//! HTTP (RFC 8935), checks each against what configuration pins for its
//! issuer, and writes the user to the tenant's revocation list before it
//! answers `202`. The poll and the expiry rule are the Token Service's.
//!
//! # What makes an event authentic
//!
//! The endpoint is "authenticated" (IDN-144) and its events are "signed"
//! (IDN-145). The specification does not say how (IDN-Q16, REV-Q15); ADR 0023
//! records this crate's answer:
//!
//! * **A signature by a key pinned for the issuer.** Configuration pins, for
//!   each issuer, its exact `iss`, one to eight keys and the algorithm of
//!   each: RS256 with a 2048- to 4096-bit modulus, or ES256 (ADR 0004). The
//!   algorithm is the key's, never the header's. Keys are not fetched from a
//!   JWKS endpoint at run time: an issuer that rotates is pinned again, with
//!   the old and the new key overlapping.
//! * **A token typed for this use.** The authenticated header must say
//!   `typ: secevent+jwt`, so an ID token or an access token the same key
//!   signed is not read as an event (RFC 8417 section 2.3).
//! * **Addressed here, and fresh.** `aud` must name this receiver, and `iat`
//!   must fall inside the issuer's window (one day by default, at most a
//!   week) and at most a minute ahead of the receiver's clock. A token a few
//!   minutes ahead is deferred, not refused.
//! * **Bound to one tenant and to named identity providers.** A token never
//!   names its tenant: the tenant is the one configuration pins for the
//!   issuer. The subject must be an RFC 9493 `iss_sub` identifier (or a
//!   complex subject whose `user` is one) whose `iss` is an identity provider
//!   the issuer is pinned to speak for. One tenant's identity provider
//!   therefore cannot revoke another tenant's users.
//!
//! Client authentication at the transport (mutual TLS, or a gateway in front
//! that checks a credential) is a deployment's choice and not required here:
//! no event is believed without the signature above.
//!
//! # The checks, in order
//!
//! | # | Check | Refusal | `err` |
//! |---|---|---|---|
//! | 1 | A compact JWS of at most 16 KiB in its canonical spelling | [`Rejection::NotCompact`] | `invalid_request` |
//! | 2 | The unauthenticated `iss` names a pinned issuer | [`Rejection::UnknownIssuer`] | `invalid_issuer` |
//! | 3 | The unauthenticated `kid` names one of its keys (a `kid` not yet pinned is deferred) | [`Rejection::KidMissing`] | `invalid_key` |
//! | 4 | The signature verifies; the header names the pinned algorithm and no `crit` | [`Rejection::BadSignature`], [`Rejection::AlgorithmNotPinned`], [`Rejection::CriticalHeader`] | `invalid_key`, `invalid_request` |
//! | 5 | `typ` is `secevent+jwt` | [`Rejection::NotTyped`] | `invalid_request` |
//! | 6 | The authenticated `iss` is the same; `jti` and `iat` are present and well-formed | [`Rejection::MalformedClaims`] | `invalid_request` |
//! | 7 | `aud` names this receiver | [`Rejection::WrongAudience`] | `invalid_audience` |
//! | 8 | `iat` is inside the window (a few minutes ahead is deferred) | [`Rejection::Stale`], [`Rejection::IssuedInFuture`] | `invalid_request` |
//! | 9 | Exactly one event, of a type configured for the issuer | [`Rejection::EventCount`], [`Rejection::EventTypeNotAccepted`] | `invalid_request` |
//! | 10 | The subject is named once: in `sub_id`, not also in the event, and a `sub` beside it names the same person | [`Rejection::AmbiguousSubject`] | `invalid_request` |
//! | 11 | `sub_id` is an accepted format | [`Rejection::SubjectFormatNotAccepted`] | `invalid_request` |
//! | 12 | The subject's identity provider is one the issuer speaks for | [`Rejection::SubjectIssuerNotAllowed`] | `access_denied` |
//!
//! A refusal is final: `400`, and the transmitter does not retry. Three
//! conditions are not the token's fault and are deferred instead, with `503`
//! and `Retry-After`, so that a genuine revocation is never lost to them: a
//! `kid` the issuer has not pinned yet (a rotation), an `iat` up to five
//! minutes ahead of the receiver's clock, and an issuer that has used its
//! write budget ([`DeferReason`]).
//!
//! An event type is accepted only if configuration lists its exact URI for
//! the issuer. A type that is not listed is refused with `400`, never
//! acknowledged and dropped: a misspelt URI in configuration or at the
//! transmitter must show as an error, not as a terminated user who keeps
//! running.
//!
//! # When it answers
//!
//! `202` only after the [`RevocationSink`] reports the user's entry durable
//! (REV-137: "a sub entry is on the list when the endpoint responds"). If the
//! subject mapping, the list or the replay store cannot answer, the receiver
//! answers `503` with `Retry-After` and has acknowledged nothing, so the
//! transmitter's retry is processed in full. A repeat of a token already
//! accepted is answered `202` and writes nothing. A `jti` reused for other
//! bytes is processed (the token is authentic and can only revoke) and
//! reported.
//!
//! # How much an issuer may write
//!
//! Each issuer has a write budget, 600 entries a minute by default, as a
//! token bucket. Beyond it the receiver defers, so a mass revocation is
//! slowed and not lost, and a stolen issuer key cannot fill the list faster
//! than the operator can unpin the issuer. The list's own capacity per tenant
//! is the list's to guard.
//!
//! # What a session revocation covers
//!
//! A session revocation is written with a bound, [`UserRevocation::issued_before`]:
//! the user's trees whose root access token was issued at or before the
//! event. "Every live tree for that sub is revoked", and a later sign-in is
//! not. A disablement or a deletion has no bound. A list that cannot express
//! the bound writes the entry without it, which refuses more.
//!
//! # What it never does
//!
//! * **Lift.** No event removes an entry, whatever it says (a SCIM
//!   activation, a session established): lifting stays a two-person act.
//! * **Read raw SCIM.** A SCIM lifecycle hook is accepted only as a signed
//!   security event token (RFC 9967), never as a SCIM request, which carries
//!   no signature.
//! * **Keep the token or the person.** Neither the token nor the identity
//!   provider's subject is stored or logged. The replay store keeps digests;
//!   [`Accepted`] carries the opaque handle; [`IdpSubject`] prints its
//!   subject's length, not its text.
//! * **Read a clock or hold a key.** The time is an argument, the issuers'
//!   keys are public and pinned, and the subject mapping and the list are
//!   reached through [`SubjectResolver`] and [`RevocationSink`].
//!
//! Managing Shared Signals streams and receiving events by polling follow
//! after Release 2 (IDN-152), and are not here.
//!
//! # Event types
//!
//! [`event_types`] names the well-known URIs. Configuration must list each
//! one an issuer may send; none is accepted by default.

mod claims;
mod config;
mod ports;
pub mod push;
mod receiver;
mod rejection;
pub mod replay;
mod token;

pub use claims::IdpSubject;
pub use config::{
    Cause, ConfigError, DEFAULT_FUTURE_SKEW, DEFAULT_MAX_AGE, DEFAULT_WRITES_PER_MINUTE, Issuer,
    IssuerKey, IssuerName, IssuerSpec, KeySelection, MAX_EVENT_TYPE_LEN, MAX_EVENT_TYPES,
    MAX_FUTURE_SKEW, MAX_ISSUERS, MAX_KEYS_PER_ISSUER, MAX_KID_LEN, MAX_MAX_AGE,
    MAX_SUBJECT_ISSUERS, MAX_URI_LEN, MAX_WRITES_PER_MINUTE, MIN_MAX_AGE, PinnedKey,
    ReceiverConfig,
};
pub use ports::{RevocationSink, SubjectResolver, Unavailable, UserRevocation};
pub use receiver::{Accepted, Delivery, Dependency, Receiver};
pub use rejection::{DeferReason, Deferral, ErrorCode, Rejection};
pub use replay::{
    DEFAULT_CAPACITY, MemoryReplayStore, ReplayKey, ReplayStore, ReplayStoreError, Seen,
};
pub use token::{
    KEY_NOT_PINNED_RETRY, MAX_DEFERRABLE_AHEAD, MAX_TOKEN_LEN, Refusal, VerifiedEvent, verify,
};

/// Well-known event type URIs.
///
/// These are the spellings this crate was written against. The network policy
/// of the environment it was built in refused `openid.net` and
/// `www.rfc-editor.org`, so the final text of the Shared Signals profiles
/// (CAEP 1.0, RISC 1.0) and of RFC 9967 was not read while writing them; ADR
/// 0023 lists each as unverified until a reviewer with access confirms it.
/// They are constants for configuration, and none is accepted unless
/// configuration lists it.
pub mod event_types {
    /// CAEP *Session Revoked*: a session of the subject was revoked.
    pub const CAEP_SESSION_REVOKED: &str =
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    /// RISC *Account Disabled*: the subject's account was disabled.
    pub const RISC_ACCOUNT_DISABLED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    /// RISC *Account Purged*: the subject's account was deleted.
    pub const RISC_ACCOUNT_PURGED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-purged";
    /// SCIM *deactivate* (RFC 9967 section 2.4.6, spelled as that RFC's table
    /// of contents spells it; earlier drafts wrote `SCIM` in capitals).
    pub const SCIM_DEACTIVATE: &str = "urn:ietf:params:scim:event:prov:deactivate";
}
