//! One clock policy for every timestamp the product judges (CR-18).
//!
//! Four crates once judged time with four constants: a delegation token's
//! `iat` could be 1 s ahead of the verifier, an exchange proof's 500 ms, a
//! federated token's 30 s and an edge access token's 60 s, and each wrote its
//! own expiry comparison. One token could then be fresh at one gate and stale
//! at the next for no reason a reader could name. [`FreshnessPolicy`] is the
//! one place that says how far ahead a timestamp may be and how long after
//! its expiry a credential is still taken, and every verifier asks it.
//!
//! The defaults are the strict end of what the four constants did:
//!
//! - A timestamp may be at most [`FreshnessPolicy::DEFAULT_MAX_SKEW_AHEAD`]
//!   (one second) ahead of the verifier's clock. A node whose clock is more
//!   than 500 ms from the signed time in its revocation heartbeat marks
//!   itself stale, so two nodes that are not stale differ by at most a
//!   second, and JWT times are whole seconds.
//! - Expiry gets no leeway. A credential is refused from the moment its
//!   issuer said it expires. A leeway would be a window in which every
//!   expired credential is still accepted, for every caller, and the clock
//!   it would excuse is the verifier's own.
//!
//! Both can be configured for a verifier that trusts an outside issuer's
//! clock less, but neither without a cap: the skew ahead at most
//! [`FreshnessPolicy::MAX_SKEW_AHEAD`] (five minutes, RFC 9068 section 4's
//! "some small leeway, usually no more than a few minutes") and the expiry
//! leeway at most [`FreshnessPolicy::MAX_EXPIRY_LEEWAY`] (thirty seconds,
//! below the shortest token lifetime an issuer may be held to, so that no
//! credential is accepted for as long again as it lived).
//!
//! The policy reads no clock. A caller passes `now`, as every decision in
//! this crate takes its inputs, and a test passes whatever time it likes.

use std::time::Duration;

use crate::time::UnixMillis;

/// Why a [`FreshnessPolicy`] could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FreshnessError {
    /// The skew allowed for a timestamp ahead of the clock is above
    /// [`FreshnessPolicy::MAX_SKEW_AHEAD`].
    #[error("a timestamp may be allowed at most five minutes ahead of the clock")]
    SkewAheadTooLarge,
    /// The leeway on expiry is above [`FreshnessPolicy::MAX_EXPIRY_LEEWAY`].
    #[error("the expiry leeway must be at most thirty seconds")]
    ExpiryLeewayTooLarge,
}

/// How far ahead of the clock a timestamp may be, and how long after its
/// expiry a credential is still taken.
///
/// The fields are private so that a policy outside the caps cannot exist.
/// Build one with [`FreshnessPolicy::DEFAULT`] or [`FreshnessPolicy::new`].
///
/// ```
/// use std::time::Duration;
/// use tatarus_core::UnixMillis;
/// use tatarus_core::freshness::FreshnessPolicy;
///
/// let policy = FreshnessPolicy::DEFAULT;
/// let now = UnixMillis::from_secs(1_800_000_000);
/// let issued = UnixMillis::from_secs(1_800_000_001); // one second ahead
/// let expires = UnixMillis::from_secs(1_800_000_060);
/// assert!(!policy.is_not_yet_valid(issued, now));
/// assert!(!policy.is_expired(expires, now));
/// assert!(policy.within_lifetime(issued, expires, now));
/// assert!(policy.is_expired(expires, expires));
/// assert!(FreshnessPolicy::new(Duration::from_secs(10 * 60), Duration::ZERO).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessPolicy {
    max_skew_ahead: Duration,
    expiry_leeway: Duration,
}

impl FreshnessPolicy {
    /// How far ahead of the clock a timestamp may be unless configured
    /// otherwise: one second.
    pub const DEFAULT_MAX_SKEW_AHEAD: Duration = Duration::from_secs(1);
    /// The most that may be configured for a timestamp ahead of the clock:
    /// five minutes.
    pub const MAX_SKEW_AHEAD: Duration = Duration::from_secs(5 * 60);
    /// The leeway on expiry unless configured otherwise: none.
    pub const DEFAULT_EXPIRY_LEEWAY: Duration = Duration::ZERO;
    /// The most leeway on expiry that may be configured: thirty seconds.
    pub const MAX_EXPIRY_LEEWAY: Duration = Duration::from_secs(30);

    /// The default policy: one second ahead, no leeway on expiry.
    pub const DEFAULT: Self = Self {
        max_skew_ahead: Self::DEFAULT_MAX_SKEW_AHEAD,
        expiry_leeway: Self::DEFAULT_EXPIRY_LEEWAY,
    };

    /// How far ahead of the clock a timestamp from an outside party may be:
    /// thirty seconds.
    pub const OUTSIDE_PARTY_MAX_SKEW_AHEAD: Duration = Duration::from_secs(30);

    /// The policy for a timestamp an outside party wrote: an identity
    /// provider's token or security event, or a partner's signed message.
    /// The cluster's heartbeat holds only its own nodes to a second, so a
    /// party outside it gets [`Self::OUTSIDE_PARTY_MAX_SKEW_AHEAD`]. Expiry
    /// still gets no leeway. Every verifier of an outside party's clock
    /// defaults to it: the edge's access tokens (`tatarus-edge-auth`), the
    /// federation adapters, the security event receiver and partner
    /// messages, so one identity provider is judged by one rule whether it
    /// sends an access token, an identity token or an event.
    pub const OUTSIDE_PARTY: Self = Self {
        max_skew_ahead: Self::OUTSIDE_PARTY_MAX_SKEW_AHEAD,
        expiry_leeway: Self::DEFAULT_EXPIRY_LEEWAY,
    };

    /// Builds a policy with both values set.
    ///
    /// # Errors
    /// Returns [`FreshnessError::SkewAheadTooLarge`] when `max_skew_ahead` is
    /// above [`Self::MAX_SKEW_AHEAD`] and [`FreshnessError::ExpiryLeewayTooLarge`]
    /// when `expiry_leeway` is above [`Self::MAX_EXPIRY_LEEWAY`].
    pub const fn new(
        max_skew_ahead: Duration,
        expiry_leeway: Duration,
    ) -> Result<Self, FreshnessError> {
        if max_skew_ahead.as_millis() > Self::MAX_SKEW_AHEAD.as_millis() {
            return Err(FreshnessError::SkewAheadTooLarge);
        }
        if expiry_leeway.as_millis() > Self::MAX_EXPIRY_LEEWAY.as_millis() {
            return Err(FreshnessError::ExpiryLeewayTooLarge);
        }
        Ok(Self {
            max_skew_ahead,
            expiry_leeway,
        })
    }

    /// This policy with another skew allowed ahead of the clock.
    ///
    /// # Errors
    /// Returns [`FreshnessError::SkewAheadTooLarge`] above [`Self::MAX_SKEW_AHEAD`].
    pub const fn with_max_skew_ahead(
        self,
        max_skew_ahead: Duration,
    ) -> Result<Self, FreshnessError> {
        Self::new(max_skew_ahead, self.expiry_leeway)
    }

    /// This policy with another leeway on expiry.
    ///
    /// # Errors
    /// Returns [`FreshnessError::ExpiryLeewayTooLarge`] above [`Self::MAX_EXPIRY_LEEWAY`].
    pub const fn with_expiry_leeway(self, expiry_leeway: Duration) -> Result<Self, FreshnessError> {
        Self::new(self.max_skew_ahead, expiry_leeway)
    }

    /// How far ahead of the clock a timestamp may be.
    #[must_use]
    pub const fn max_skew_ahead(&self) -> Duration {
        self.max_skew_ahead
    }

    /// How long after its expiry a credential is still taken.
    #[must_use]
    pub const fn expiry_leeway(&self) -> Duration {
        self.expiry_leeway
    }

    /// Whether a timestamp that must not lie in the future (`iat`, `nbf`,
    /// `auth_time`, a signed heartbeat) is further ahead of `now` than the
    /// policy allows. A timestamp exactly at the limit is valid.
    #[must_use]
    pub fn is_not_yet_valid(&self, starts_at: UnixMillis, now: UnixMillis) -> bool {
        starts_at > now.plus(self.max_skew_ahead)
    }

    /// Whether `now` is at or after `expires_at` plus the leeway. A credential
    /// is expired at the very millisecond its issuer named, so with the
    /// default leeway `is_expired(t, t)` is true.
    #[must_use]
    pub fn is_expired(&self, expires_at: UnixMillis, now: UnixMillis) -> bool {
        now >= expires_at.plus(self.expiry_leeway)
    }

    /// Whether a credential valid from `starts_at` to `expires_at` is taken
    /// at `now`: neither [`Self::is_not_yet_valid`] nor [`Self::is_expired`].
    /// A credential whose end is not after its start is never within its
    /// lifetime, whatever the clock says.
    #[must_use]
    pub fn within_lifetime(
        &self,
        starts_at: UnixMillis,
        expires_at: UnixMillis,
        now: UnixMillis,
    ) -> bool {
        expires_at > starts_at
            && !self.is_not_yet_valid(starts_at, now)
            && !self.is_expired(expires_at, now)
    }
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

    fn at(offset_ms: i64) -> UnixMillis {
        UnixMillis(NOW.0.saturating_add(offset_ms))
    }

    #[test]
    fn the_default_is_one_second_ahead_and_no_expiry_leeway() {
        assert_eq!(
            FreshnessPolicy::DEFAULT.max_skew_ahead(),
            Duration::from_secs(1)
        );
        assert_eq!(FreshnessPolicy::DEFAULT.expiry_leeway(), Duration::ZERO);
        assert_eq!(FreshnessPolicy::default(), FreshnessPolicy::DEFAULT);
        assert_eq!(
            FreshnessPolicy::new(Duration::from_secs(1), Duration::ZERO),
            Ok(FreshnessPolicy::DEFAULT)
        );
    }

    #[test]
    fn the_outside_party_policy_is_within_the_caps_and_strict_on_expiry() {
        let policy = FreshnessPolicy::OUTSIDE_PARTY;
        assert_eq!(policy.max_skew_ahead(), Duration::from_secs(30));
        assert_eq!(policy.expiry_leeway(), Duration::ZERO);
        assert_eq!(
            FreshnessPolicy::new(policy.max_skew_ahead(), policy.expiry_leeway()),
            Ok(policy)
        );
        assert!(policy.max_skew_ahead() > FreshnessPolicy::DEFAULT.max_skew_ahead());
        assert!(policy.is_expired(at(0), at(0)));
    }

    #[test]
    fn a_timestamp_is_not_yet_valid_one_millisecond_past_the_skew() {
        let policy = FreshnessPolicy::DEFAULT;
        assert!(
            !policy.is_not_yet_valid(at(-5_000), NOW),
            "the past is valid"
        );
        assert!(!policy.is_not_yet_valid(NOW, NOW), "now is valid");
        assert!(!policy.is_not_yet_valid(at(999), NOW));
        assert!(
            !policy.is_not_yet_valid(at(1_000), NOW),
            "exactly the skew is valid"
        );
        assert!(
            policy.is_not_yet_valid(at(1_001), NOW),
            "one millisecond more is not"
        );
        assert!(policy.is_not_yet_valid(at(60_000), NOW));
    }

    #[test]
    fn a_wider_skew_moves_the_boundary_and_nothing_else() {
        let policy = FreshnessPolicy::DEFAULT
            .with_max_skew_ahead(Duration::from_secs(30))
            .unwrap();
        assert!(!policy.is_not_yet_valid(at(30_000), NOW));
        assert!(policy.is_not_yet_valid(at(30_001), NOW));
        assert_eq!(policy.expiry_leeway(), Duration::ZERO);
        assert!(policy.is_expired(NOW, NOW));
    }

    #[test]
    fn a_credential_is_expired_at_the_millisecond_its_issuer_named() {
        let policy = FreshnessPolicy::DEFAULT;
        assert!(
            !policy.is_expired(at(1), NOW),
            "one millisecond before expiry"
        );
        assert!(policy.is_expired(NOW, NOW), "at expiry");
        assert!(policy.is_expired(at(-1), NOW), "after expiry");
        // Whole-second claims: `exp` of the next second is still live.
        assert!(!policy.is_expired(UnixMillis::from_secs(NOW.as_secs() + 1), NOW));
        assert!(policy.is_expired(UnixMillis::from_secs(NOW.as_secs()), NOW));
    }

    #[test]
    fn an_expiry_leeway_is_applied_exactly_and_is_capped() {
        let policy = FreshnessPolicy::DEFAULT
            .with_expiry_leeway(Duration::from_secs(30))
            .unwrap();
        assert!(!policy.is_expired(at(-29_999), NOW), "inside the leeway");
        assert!(
            policy.is_expired(at(-30_000), NOW),
            "at the end of the leeway"
        );
        assert!(policy.is_expired(at(-30_001), NOW));
        assert!(
            !policy.is_expired(NOW, NOW),
            "with leeway, expiry itself is still live"
        );
        assert_eq!(policy.max_skew_ahead(), Duration::from_secs(1));
    }

    #[test]
    fn the_caps_refuse_one_millisecond_too_much() {
        assert!(FreshnessPolicy::new(Duration::from_secs(5 * 60), Duration::ZERO).is_ok());
        assert_eq!(
            FreshnessPolicy::new(Duration::from_millis(5 * 60 * 1000 + 1), Duration::ZERO),
            Err(FreshnessError::SkewAheadTooLarge)
        );
        assert!(FreshnessPolicy::new(Duration::ZERO, Duration::from_secs(30)).is_ok());
        assert_eq!(
            FreshnessPolicy::new(Duration::ZERO, Duration::from_millis(30_001)),
            Err(FreshnessError::ExpiryLeewayTooLarge)
        );
        assert_eq!(
            FreshnessPolicy::DEFAULT.with_max_skew_ahead(Duration::MAX),
            Err(FreshnessError::SkewAheadTooLarge)
        );
        assert_eq!(
            FreshnessPolicy::DEFAULT.with_expiry_leeway(Duration::from_secs(31)),
            Err(FreshnessError::ExpiryLeewayTooLarge)
        );
        // Zero is allowed on both: the strictest policy there is.
        let strict = FreshnessPolicy::new(Duration::ZERO, Duration::ZERO).unwrap();
        assert!(strict.is_not_yet_valid(at(1), NOW));
        assert!(!strict.is_not_yet_valid(NOW, NOW));
    }

    #[test]
    fn within_lifetime_is_both_checks_and_a_sane_interval() {
        let policy = FreshnessPolicy::DEFAULT;
        let start = at(-10_000);
        let end = at(50_000);
        assert!(policy.within_lifetime(start, end, NOW));
        assert!(policy.within_lifetime(start, end, start), "at the start");
        assert!(
            policy.within_lifetime(start, end, at(49_999)),
            "just before the end"
        );
        assert!(!policy.within_lifetime(start, end, end), "at the end");
        assert!(
            !policy.within_lifetime(start, end, at(-11_001)),
            "more than the skew before the start"
        );
        assert!(
            policy.within_lifetime(start, end, at(-11_000)),
            "exactly the skew before the start"
        );
        // An interval that ends where or before it starts is never live.
        assert!(!policy.within_lifetime(NOW, NOW, NOW));
        assert!(!policy.within_lifetime(end, start, NOW));
    }

    #[test]
    fn times_at_the_edge_of_the_range_saturate_and_fail_closed() {
        let policy = FreshnessPolicy::DEFAULT
            .with_expiry_leeway(Duration::from_secs(30))
            .unwrap();
        // Adding the skew to a `now` at the top of the range saturates there,
        // so a start at the top is not ahead of it; a start far ahead of an
        // ordinary clock still is, and a credential that starts at the top
        // can never be within its lifetime because nothing ends after it.
        assert!(!policy.is_not_yet_valid(UnixMillis(i64::MAX), UnixMillis(i64::MAX - 1)));
        assert!(policy.is_not_yet_valid(UnixMillis(i64::MAX), NOW));
        assert!(!policy.within_lifetime(
            UnixMillis(i64::MAX),
            UnixMillis(i64::MAX),
            UnixMillis(i64::MAX - 1)
        ));
        // An expiry at the top of the range plus leeway saturates: it is
        // expired only at the top itself.
        assert!(policy.is_expired(UnixMillis(i64::MAX), UnixMillis(i64::MAX)));
        assert!(!policy.is_expired(UnixMillis(i64::MAX), UnixMillis(i64::MAX - 1)));
        // A clock before the epoch sees every ordinary credential as not yet valid.
        assert!(policy.is_not_yet_valid(NOW, UnixMillis(i64::MIN)));
    }

    #[test]
    fn the_four_old_constants_are_expressible_and_the_defaults_are_the_strict_end() {
        // tatarus-token: 1 s ahead, no expiry leeway.
        assert_eq!(
            FreshnessPolicy::new(Duration::from_secs(1), Duration::ZERO).unwrap(),
            FreshnessPolicy::DEFAULT
        );
        // tatarus-exchange-proof: 500 ms ahead. Stricter than the default; a
        // policy may be tightened below the default.
        let proof = FreshnessPolicy::new(Duration::from_millis(500), Duration::ZERO).unwrap();
        assert!(proof.is_not_yet_valid(at(501), NOW));
        assert!(!FreshnessPolicy::DEFAULT.is_not_yet_valid(at(501), NOW));
        // tatarus-federation: 30 s ahead.
        assert!(FreshnessPolicy::new(Duration::from_secs(30), Duration::ZERO).is_ok());
        // tatarus-edge-auth: 60 s ahead by default, up to 5 min; expiry
        // leeway none by default, up to 30 s.
        assert!(FreshnessPolicy::new(Duration::from_secs(60), Duration::ZERO).is_ok());
        assert!(FreshnessPolicy::new(Duration::from_secs(5 * 60), Duration::from_secs(30)).is_ok());
    }
}
