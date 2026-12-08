//! The receiver: from a token to a durable revocation, or a refusal.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tatarus_core::{Namespace, UnixMillis, UserHandle};

use crate::config::{Cause, IssuerName, ReceiverConfig};
use crate::ports::{RevocationSink, ScimLookup, SubjectResolver, UserRevocation};
use crate::rejection::{DeferReason, Deferral, Rejection};
use crate::replay::{ReplayKey, ReplayStore, Seen};
use crate::token::{Refusal, verify_event};

/// Which dependency could not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dependency {
    /// The replay store.
    ReplayStore,
    /// The Token Service's subject mapping.
    SubjectResolver,
    /// The revocation list.
    RevocationList,
}

/// What became of one delivered token. Each variant fixes the HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The user's entry is durable on the list, now or from an earlier
    /// delivery of the same token. Answered `202 Accepted`.
    Accepted(Accepted),
    /// The token was refused for good and nothing was written. Answered
    /// `400` with the RFC 8935 error object.
    Rejected(Rejection),
    /// The token may be accepted later and nothing was written. Answered
    /// `503 Service Unavailable` with `Retry-After`.
    Deferred(Deferral),
    /// A dependency could not answer. Nothing was acknowledged; the
    /// transmitter retries. Answered `503 Service Unavailable`.
    Unavailable(Dependency),
}

/// An accepted event, for the receipt and the log. It carries the opaque
/// handle and never the identity provider's subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The issuer, by its configured name.
    pub issuer: IssuerName,
    /// The tenant whose list holds the entry.
    pub tenant: Namespace,
    /// What the identity provider reported.
    pub cause: Cause,
    /// The user's handle, or `None` for a repeat delivery, which is answered
    /// from the replay store without asking the Token Service again.
    pub user: Option<UserHandle>,
    /// Whether this delivery repeated one already accepted. A repeat writes
    /// nothing: if the entry has been lifted since, it stays lifted.
    pub repeat: bool,
    /// Whether the replay store remembered the token. `false` when the
    /// issuer's share was full or the store was unavailable after the entry
    /// was written; see [`crate::replay`].
    pub replay_recorded: bool,
    /// Whether the token's `jti` was seen before with other signed bytes. The
    /// token is authentic and was processed, since accepting it can only
    /// revoke; a reused `jti` is worth an alert all the same.
    pub jti_reused: bool,
    /// The token's identity for the log: a digest of its issuer and `jti`,
    /// which carries no claim of the token.
    pub event_id: ReplayKey,
}

/// A token bucket for one issuer's writes.
///
/// One write is [`WRITE_UNITS`] units, and at `per_minute` writes a minute
/// each millisecond adds exactly `per_minute` units, so refilling divides
/// nothing and loses nothing: a transmitter that retries every few
/// milliseconds cannot stop the bucket from refilling by rounding.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    units: u64,
    updated: UnixMillis,
}

/// The units of one write: the milliseconds in a minute.
const WRITE_UNITS: u64 = 60_000;

impl Bucket {
    fn full(per_minute: u32, now: UnixMillis) -> Self {
        Self {
            units: u64::from(per_minute).saturating_mul(WRITE_UNITS),
            updated: now,
        }
    }

    /// Refills at `per_minute` writes a minute up to `per_minute`, then takes
    /// one write, or says how long until one is there.
    fn take(&mut self, per_minute: u32, now: UnixMillis) -> Result<(), Duration> {
        let rate = u64::from(per_minute);
        let capacity = rate.saturating_mul(WRITE_UNITS);
        let elapsed_ms = u64::try_from(now.since(self.updated).as_millis()).unwrap_or(u64::MAX);
        self.units = self
            .units
            .saturating_add(elapsed_ms.saturating_mul(rate))
            .min(capacity);
        if now > self.updated {
            self.updated = now;
        }
        if self.units >= WRITE_UNITS {
            self.units = self.units.saturating_sub(WRITE_UNITS);
            return Ok(());
        }
        let missing = WRITE_UNITS.saturating_sub(self.units);
        Err(Duration::from_millis(missing.div_ceil(rate.max(1))))
    }

    /// Gives back a write that was taken but not made.
    fn refund(&mut self, per_minute: u32) {
        let capacity = u64::from(per_minute).saturating_mul(WRITE_UNITS);
        self.units = self.units.saturating_add(WRITE_UNITS).min(capacity);
    }
}

/// The identity-provider event receiver.
///
/// It reads no clock: each call is given the time. It holds no key: the
/// issuers' public keys come pinned in its configuration, the subject
/// mapping is the Token Service's, and the list's keys are the Revocation
/// service's.
#[derive(Debug)]
pub struct Receiver<R, S, P> {
    config: ReceiverConfig,
    resolver: R,
    sink: S,
    replay: P,
    budgets: Mutex<HashMap<String, Bucket>>,
}

impl<R: SubjectResolver, S: RevocationSink, P: ReplayStore> Receiver<R, S, P> {
    /// Builds a receiver over checked configuration and its three
    /// dependencies.
    pub fn new(config: ReceiverConfig, resolver: R, sink: S, replay: P) -> Self {
        Self {
            config,
            resolver,
            sink,
            replay,
            budgets: Mutex::new(HashMap::new()),
        }
    }

    /// The configuration the receiver enforces.
    pub fn config(&self) -> &ReceiverConfig {
        &self.config
    }

    /// Handles one delivered token at time `now`.
    ///
    /// The steps, in order: check the token (a failure is
    /// [`Delivery::Rejected`] or, when it may pass later,
    /// [`Delivery::Deferred`], and nothing else happens); consult the replay
    /// store (a repeat is accepted at once); take one write from the issuer's
    /// budget (an empty budget defers); map the person to their handle; write
    /// the entry and wait until it is durable; only then remember the token.
    /// A dependency that fails before the entry is durable makes the answer
    /// [`Delivery::Unavailable`], gives the write back to the budget, and
    /// remembers nothing, so the retry is processed in full.
    pub fn receive(&self, body: &[u8], now: UnixMillis) -> Delivery {
        let event = match verify_event(body, &self.config, now) {
            Ok(event) => event,
            Err(Refusal::Rejected(rejection)) => return Delivery::Rejected(rejection),
            Err(Refusal::Deferred(deferral)) => return Delivery::Deferred(deferral),
        };
        let issuer = event.issuer();
        let key = ReplayKey::new(issuer.issuer(), event.jti());
        let signed_digest = event.signed_digest();
        let accepted =
            |user: Option<UserHandle>, repeat: bool, replay_recorded: bool, jti_reused: bool| {
                Delivery::Accepted(Accepted {
                    issuer: issuer.name().clone(),
                    tenant: issuer.tenant().clone(),
                    cause: event.cause(),
                    user,
                    repeat,
                    replay_recorded,
                    jti_reused,
                    event_id: key,
                })
            };

        let jti_reused = match self.replay.seen(&key, &signed_digest, now) {
            Ok(Seen::New) => false,
            Ok(Seen::Same) => return accepted(None, true, true, false),
            Ok(Seen::Different) => true,
            Err(_) => return Delivery::Unavailable(Dependency::ReplayStore),
        };

        let per_minute = issuer.writes_per_minute();
        if let Err(wait) = self.take_write(issuer.issuer(), per_minute, now) {
            return Delivery::Deferred(Deferral {
                reason: DeferReason::WriteBudget,
                retry_after: wait,
            });
        }

        let mapped;
        let identity = match event.subject() {
            crate::EventSubject::Identity(identity) => identity,
            crate::EventSubject::Scim(resource) => {
                let identity = match self.resolver.enrolled_scim_user(
                    issuer.tenant(),
                    issuer.issuer(),
                    resource,
                ) {
                    Ok(ScimLookup::Enrolled(identity)) => identity,
                    Ok(ScimLookup::NotEnrolled) => {
                        return Delivery::Rejected(Rejection::SubjectNotEnrolled);
                    }
                    Err(_) => {
                        self.refund_write(issuer.issuer(), per_minute);
                        return Delivery::Unavailable(Dependency::SubjectResolver);
                    }
                };
                if !issuer.speaks_for(identity.issuer()) {
                    // `CCA-027`: The enrolled SCIM mapping is receiver-side state, not a
                    // malformed transmitter token; fail retryably (503) so fixing the
                    // enrollment table allows the transmitter's retry to land the kill,
                    // while intentionally NOT refunding the per-minute write quota so a
                    // compromised transmitter cannot flood cross-issuer SETs free of rate limits.
                    return Delivery::Unavailable(Dependency::SubjectResolver);
                }
                mapped = identity;
                &mapped
            }
        };
        let Ok(user) = self.resolver.resolve(issuer.tenant(), identity) else {
            self.refund_write(issuer.issuer(), per_minute);
            return Delivery::Unavailable(Dependency::SubjectResolver);
        };
        let revocation = UserRevocation {
            tenant: issuer.tenant().clone(),
            user: user.clone(),
            cause: event.cause(),
            issuer: issuer.name().clone(),
            issued_before: issued_before(event.cause(), event.issued_at(), event.event_time()),
        };
        if self.sink.revoke_user(&revocation).is_err() {
            self.refund_write(issuer.issuer(), per_minute);
            return Delivery::Unavailable(Dependency::RevocationList);
        }

        // The entry is durable. Remember the token until its `iat` leaves the
        // window, after which the age check refuses it anyway.
        let until = event
            .issued_at()
            .plus(issuer.max_age())
            .plus(self.config.future_skew());
        let recorded = self.replay.remember(key, signed_digest, until, now).is_ok();
        accepted(Some(user), false, recorded, jti_reused)
    }

    fn take_write(&self, issuer: &str, per_minute: u32, now: UnixMillis) -> Result<(), Duration> {
        let mut budgets = self.budgets.lock().unwrap_or_else(PoisonError::into_inner);
        budgets
            .entry(issuer.to_owned())
            .or_insert_with(|| Bucket::full(per_minute, now))
            .take(per_minute, now)
    }

    fn refund_write(&self, issuer: &str, per_minute: u32) {
        let mut budgets = self.budgets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bucket) = budgets.get_mut(issuer) {
            bucket.refund(per_minute);
        }
    }
}

/// The bound of a session revocation: the trees whose root access token was
/// issued at or before the event. The event's own time when it gives one and
/// it is not after the token's `iat`, else the `iat`. A disablement or a
/// deletion has no bound.
fn issued_before(
    cause: Cause,
    issued_at: UnixMillis,
    event_time: Option<UnixMillis>,
) -> Option<UnixMillis> {
    match cause {
        Cause::SessionRevoked => Some(event_time.map_or(issued_at, |time| time.min(issued_at))),
        Cause::UserDisabled | Cause::UserDeleted => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_starts_full_refills_and_says_how_long_to_wait() {
        let start = UnixMillis(0);
        let mut bucket = Bucket::full(2, start);
        assert!(bucket.take(2, start).is_ok());
        assert!(bucket.take(2, start).is_ok());
        // Empty: two writes a minute is one every 30 s.
        assert_eq!(bucket.take(2, start), Err(Duration::from_secs(30)));
        assert_eq!(
            bucket.take(2, UnixMillis(29_999)),
            Err(Duration::from_millis(1))
        );
        assert!(bucket.take(2, UnixMillis(30_000)).is_ok());
        // A refund gives one write back, never beyond the capacity.
        bucket.refund(2);
        bucket.refund(2);
        bucket.refund(2);
        assert!(bucket.take(2, UnixMillis(30_000)).is_ok());
        assert!(bucket.take(2, UnixMillis(30_000)).is_ok());
        assert!(bucket.take(2, UnixMillis(30_000)).is_err());
        // A clock that goes back refills nothing and changes nothing else.
        assert!(bucket.take(2, UnixMillis(0)).is_err());
    }

    #[test]
    fn frequent_calls_cannot_stop_a_bucket_from_refilling() {
        // Two writes a minute, asked for every 10 ms: the refill of each call
        // is kept exactly, so the next write arrives after 30 s as it would
        // with no calls at all.
        let mut bucket = Bucket::full(2, UnixMillis(0));
        assert!(bucket.take(2, UnixMillis(0)).is_ok());
        assert!(bucket.take(2, UnixMillis(0)).is_ok());
        let mut now = 10;
        while now < 30_000 {
            assert!(bucket.take(2, UnixMillis(now)).is_err(), "{now}");
            now += 10;
        }
        assert!(bucket.take(2, UnixMillis(30_000)).is_ok());
    }

    #[test]
    fn only_a_session_revocation_is_bounded() {
        let iat = UnixMillis(10_000);
        assert_eq!(issued_before(Cause::SessionRevoked, iat, None), Some(iat));
        assert_eq!(
            issued_before(Cause::SessionRevoked, iat, Some(UnixMillis(9_000))),
            Some(UnixMillis(9_000))
        );
        // An event time after the token's issue is not believed past it.
        assert_eq!(
            issued_before(Cause::SessionRevoked, iat, Some(UnixMillis(11_000))),
            Some(iat)
        );
        assert_eq!(
            issued_before(Cause::UserDisabled, iat, Some(UnixMillis(9_000))),
            None
        );
        assert_eq!(issued_before(Cause::UserDeleted, iat, None), None);
    }
}
