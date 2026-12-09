//! What configuration pins for the edge: the resource it protects, the
//! authorization servers whose access tokens it accepts and their keys, and
//! each route's demands.
//!
//! Everything is checked when the configuration is built, so a
//! configuration that could not be enforced is refused at load time.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use tatarus_core::freshness::{FreshnessError, FreshnessPolicy};
use tatarus_crypto::pinned::PinnedKey;

use crate::uri::HttpsUri;

/// The most authorization servers one resource accepts.
pub const MAX_ISSUERS: usize = 16;
/// The most keys one issuer may pin at a time: enough for a rotation that
/// overlaps the old key, the new one and a spare.
pub const MAX_KEYS_PER_ISSUER: usize = 8;
/// The longest issuer identifier, in bytes.
pub const MAX_ISSUER_LEN: usize = 512;
/// The longest `kid` that can be pinned, in bytes.
pub const MAX_KID_LEN: usize = 256;
/// The clock leeway for the claims that must not be ahead of the clock,
/// `iat`, `nbf` and `auth_time`, unless configuration sets its own. It
/// covers an identity provider whose clock runs a little fast, so that a
/// token issued a second from now is not refused as issued in the future.
/// It is never applied to `exp`, whose leeway is [`DEFAULT_EXP_LEEWAY`].
///
/// It is the skew of [`FreshnessPolicy::OUTSIDE_PARTY`], thirty seconds,
/// wider than [`FreshnessPolicy::DEFAULT_MAX_SKEW_AHEAD`]: the tokens the
/// edge judges come from an outside identity provider whose clock the
/// product does not discipline, where the one-second default is for
/// credentials minted inside the cluster. The federation adapters and the
/// security event receiver judge the same providers by the same rule, so a
/// token is not fresh at one gate and refused at the next (CR-18; it was
/// 60 s until then).
pub const DEFAULT_LEEWAY: Duration = FreshnessPolicy::OUTSIDE_PARTY_MAX_SKEW_AHEAD;
/// The most clock leeway that may be configured for `iat`, `nbf` and
/// `auth_time`: the product-wide cap [`FreshnessPolicy::MAX_SKEW_AHEAD`].
/// RFC 9068 section 4 allows "some small leeway, usually no more than a few
/// minutes".
pub const MAX_LEEWAY: Duration = FreshnessPolicy::MAX_SKEW_AHEAD;
/// The leeway for `exp` unless configuration sets its own: none, as
/// [`FreshnessPolicy::DEFAULT_EXPIRY_LEEWAY`]. A token is refused from the
/// moment its issuer said it expires. A leeway here would be a window in
/// which every expired token is still accepted, at every edge, for every
/// user, and the clock it would excuse is the edge's own.
pub const DEFAULT_EXP_LEEWAY: Duration = FreshnessPolicy::DEFAULT_EXPIRY_LEEWAY;
/// The most leeway for `exp` that may be configured: 30 seconds, the
/// product-wide cap [`FreshnessPolicy::MAX_EXPIRY_LEEWAY`]. Clocks
/// disciplined by NTP agree within a second, so this covers an identity
/// provider whose clock has drifted while staying below the shortest token
/// lifetime an issuer may be held to ([`MIN_MAX_TOKEN_LIFETIME`]): no token
/// is ever accepted for as long again as it lived.
pub const MAX_EXP_LEEWAY: Duration = FreshnessPolicy::MAX_EXPIRY_LEEWAY;
/// The longest access-token lifetime (`exp` minus `iat`) accepted unless an
/// issuer sets its own: one hour.
///
/// The tokens the edge accepts are the identity provider's own access
/// tokens, and the providers this product names issue them for about an
/// hour by default (Okta and Entra one hour, Keycloak minutes). Everything
/// the edge admits is then exchanged by the Token Service for a token that
/// lives at most 60 seconds (`TOKEN_MAX_TTL` in `tatarus-core`), so an hour
/// is already the longest credential in the system by a factor of sixty, and
/// the longest the edge has any reason to trust by default. A longer token
/// is refused rather than trusted for longer than the operator chose; an
/// issuer that cannot issue shorter ones sets its own maximum, up to
/// [`MAX_MAX_TOKEN_LIFETIME`].
pub const DEFAULT_MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(60 * 60);
/// The shortest maximum lifetime an issuer may set.
pub const MIN_MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(60);
/// The longest maximum lifetime an issuer may set: one day.
///
/// **Warning.** This is reachable only by writing it in configuration for
/// one issuer, never by default. A token accepted for a day is a credential
/// a stolen client keeps for a day: the edge hears of nothing the identity
/// provider does in between except through the Token Service's revocation
/// list. Set it only for an issuer that cannot issue shorter tokens, and put
/// a `maxAuthAge` on the routes that matter.
pub const MAX_MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a session that presented a DPoP proof stays held to DPoP after
/// its last such request, unless configuration sets its own.
pub const DEFAULT_SESSION_HOLD: Duration = Duration::from_secs(24 * 60 * 60);
/// The shortest session hold that may be configured.
pub const MIN_SESSION_HOLD: Duration = Duration::from_secs(60 * 60);
/// The longest session hold that may be configured.
pub const MAX_SESSION_HOLD: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The longest `maxAuthAge` a route may set.
pub const MAX_MAX_AUTH_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Why a configuration was refused. No variant quotes configuration text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The resource is not an absolute `https` URI in RFC 3986 normal form
    /// without query or fragment.
    #[error("the resource must be an https URI in normal form, without query or fragment")]
    Resource,
    /// No issuer, or more than [`MAX_ISSUERS`].
    #[error("between 1 and 16 issuers must be configured")]
    IssuerCount,
    /// An issuer identifier is empty, too long or not visible ASCII.
    #[error("an issuer identifier is not a printable string of at most 512 bytes")]
    Issuer,
    /// Two issuers have the same identifier.
    #[error("two issuers have the same identifier")]
    DuplicateIssuer,
    /// An issuer pins no key, or more than [`MAX_KEYS_PER_ISSUER`].
    #[error("an issuer must pin between 1 and 8 keys")]
    KeyCount,
    /// An issuer pins several keys and one of them has no `kid`.
    #[error("an issuer that pins several keys must give each a kid")]
    KidRequired,
    /// A `kid` is empty, too long or not visible ASCII.
    #[error("a kid is not a printable string of at most 256 bytes")]
    Kid,
    /// Two keys of one issuer share a `kid` or are the same key.
    #[error("two keys of one issuer share a kid or are the same key")]
    DuplicateKey,
    /// A key placed in the ES256 variant is not a P-256 key.
    #[error("an issuer key is neither RS256 nor ES256")]
    KeyAlgorithm,
    /// A maximum token lifetime outside its bounds.
    #[error("a maximum token lifetime must be between one minute and one day")]
    MaxTokenLifetime,
    /// The leeway for `iat`, `nbf` and `auth_time` is above [`MAX_LEEWAY`].
    #[error("the clock leeway must be at most five minutes")]
    Leeway,
    /// The leeway for `exp` is above [`MAX_EXP_LEEWAY`].
    #[error("the expiry leeway must be at most thirty seconds")]
    ExpLeeway,
    /// The session hold is outside its bounds.
    #[error("the session hold must be between one hour and thirty days")]
    SessionHold,
    /// A route's endpoint is not an `https` URI without query or fragment.
    #[error("a route endpoint must be an https URI without query or fragment")]
    Endpoint,
    /// A route's `maxAuthAge` is zero or above [`MAX_MAX_AUTH_AGE`].
    #[error("a route's maxAuthAge must be between one second and thirty days")]
    MaxAuthAge,
}

/// One authorization server as the operator writes it.
#[derive(Debug, Clone)]
pub struct IssuerSpec {
    /// The exact `iss` of its access tokens, which is also the value
    /// published in `authorization_servers`.
    pub issuer: String,
    /// The keys its access tokens are signed with, RS256 or ES256.
    pub keys: Vec<PinnedKey>,
    /// The longest lifetime accepted, if not [`DEFAULT_MAX_TOKEN_LIFETIME`]:
    /// between [`MIN_MAX_TOKEN_LIFETIME`] and [`MAX_MAX_TOKEN_LIFETIME`],
    /// whose warning applies to anything above the default.
    pub max_token_lifetime: Option<Duration>,
}

/// An authorization server whose access tokens the edge accepts.
#[derive(Clone)]
pub struct Issuer {
    issuer: String,
    keys: Vec<PinnedKey>,
    max_token_lifetime: Duration,
}

impl Issuer {
    /// The exact `iss` of its tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The keys pinned for it.
    #[must_use]
    pub fn keys(&self) -> &[PinnedKey] {
        &self.keys
    }

    /// The longest lifetime accepted for its tokens.
    #[must_use]
    pub fn max_token_lifetime(&self) -> Duration {
        self.max_token_lifetime
    }

    fn from_spec(spec: IssuerSpec) -> Result<Self, ConfigError> {
        if !printable(&spec.issuer, MAX_ISSUER_LEN) {
            return Err(ConfigError::Issuer);
        }
        if spec.keys.is_empty() || spec.keys.len() > MAX_KEYS_PER_ISSUER {
            return Err(ConfigError::KeyCount);
        }
        if spec.keys.len() > 1 && spec.keys.iter().any(|pinned| pinned.kid.is_none()) {
            return Err(ConfigError::KidRequired);
        }
        let mut kids = BTreeSet::new();
        let mut thumbprints = BTreeSet::new();
        for pinned in &spec.keys {
            if !pinned.key.is_admissible() {
                return Err(ConfigError::KeyAlgorithm);
            }
            if let Some(kid) = &pinned.kid {
                if !printable(kid, MAX_KID_LEN) {
                    return Err(ConfigError::Kid);
                }
                if !kids.insert(kid.as_str()) {
                    return Err(ConfigError::DuplicateKey);
                }
            }
            if !thumbprints.insert(pinned.key.thumbprint().as_str().to_owned()) {
                return Err(ConfigError::DuplicateKey);
            }
        }
        let max_token_lifetime = spec
            .max_token_lifetime
            .unwrap_or(DEFAULT_MAX_TOKEN_LIFETIME);
        if !(MIN_MAX_TOKEN_LIFETIME..=MAX_MAX_TOKEN_LIFETIME).contains(&max_token_lifetime) {
            return Err(ConfigError::MaxTokenLifetime);
        }
        Ok(Self {
            issuer: spec.issuer,
            keys: spec.keys,
            max_token_lifetime,
        })
    }
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer")
            .field("issuer", &self.issuer)
            .field("keys", &self.keys.len())
            .field("max_token_lifetime", &self.max_token_lifetime)
            .finish()
    }
}

/// The edge's configuration as the operator writes it.
#[derive(Debug, Clone)]
pub struct EdgeSpec {
    /// The resource identifier (RFC 8707, RFC 9728): the one value an access
    /// token's `aud` must hold, and the `resource` the metadata document
    /// publishes, compared and published exactly as written. It must be in
    /// RFC 3986 normal form, so it has one spelling, except that a resource
    /// with no path may be written without the `/` (`https://gate.example`),
    /// the form MCP recommends for a server's identifier.
    pub resource: String,
    /// The authorization servers whose tokens are accepted.
    pub issuers: Vec<IssuerSpec>,
    /// The clock leeway for `iat`, `nbf` and `auth_time`, if not
    /// [`DEFAULT_LEEWAY`]; at most [`MAX_LEEWAY`].
    pub leeway: Option<Duration>,
    /// The leeway for `exp`, if not [`DEFAULT_EXP_LEEWAY`], which is none;
    /// at most [`MAX_EXP_LEEWAY`].
    pub exp_leeway: Option<Duration>,
    /// How long a session stays held to DPoP after its last DPoP request,
    /// if not [`DEFAULT_SESSION_HOLD`].
    pub session_hold: Option<Duration>,
}

/// The checked configuration of the edge.
#[derive(Debug, Clone)]
pub struct EdgeConfig {
    resource: HttpsUri,
    resource_id: String,
    issuers: Vec<Issuer>,
    freshness: FreshnessPolicy,
    session_hold: Duration,
}

impl EdgeConfig {
    /// Checks `spec`.
    ///
    /// # Errors
    /// The [`ConfigError`] of the first check that fails.
    pub fn new(spec: EdgeSpec) -> Result<Self, ConfigError> {
        let resource = HttpsUri::parse(&spec.resource).map_err(|_| ConfigError::Resource)?;
        let pathless = resource.as_str().strip_suffix('/').is_some_and(|stem| {
            stem == spec.resource
                && stem
                    .strip_prefix("https://")
                    .is_some_and(|authority| !authority.contains('/'))
        });
        if resource.as_str() != spec.resource && !pathless {
            return Err(ConfigError::Resource);
        }
        if spec.issuers.is_empty() || spec.issuers.len() > MAX_ISSUERS {
            return Err(ConfigError::IssuerCount);
        }
        let mut seen = BTreeSet::new();
        let mut issuers = Vec::with_capacity(spec.issuers.len());
        for issuer in spec.issuers {
            if !seen.insert(issuer.issuer.clone()) {
                return Err(ConfigError::DuplicateIssuer);
            }
            issuers.push(Issuer::from_spec(issuer)?);
        }
        // One clock rule for the edge (CR-18): the leeway ahead of the clock
        // for `iat`, `nbf` and `auth_time`, and the leeway on `exp`. The
        // policy's caps are this crate's caps, and it checks them in the
        // order the edge always did.
        let freshness = FreshnessPolicy::new(
            spec.leeway.unwrap_or(DEFAULT_LEEWAY),
            spec.exp_leeway.unwrap_or(DEFAULT_EXP_LEEWAY),
        )
        .map_err(|error| match error {
            FreshnessError::SkewAheadTooLarge => ConfigError::Leeway,
            FreshnessError::ExpiryLeewayTooLarge => ConfigError::ExpLeeway,
        })?;
        let session_hold = spec.session_hold.unwrap_or(DEFAULT_SESSION_HOLD);
        if !(MIN_SESSION_HOLD..=MAX_SESSION_HOLD).contains(&session_hold) {
            return Err(ConfigError::SessionHold);
        }
        Ok(Self {
            resource,
            resource_id: spec.resource,
            issuers,
            freshness,
            session_hold,
        })
    }

    /// The resource as a URI in normal form, from which the metadata URL is
    /// derived.
    #[must_use]
    pub fn resource(&self) -> &HttpsUri {
        &self.resource
    }

    /// The resource identifier exactly as configured: what `aud` must equal
    /// and what the metadata document publishes.
    #[must_use]
    pub fn resource_id(&self) -> &str {
        &self.resource_id
    }

    /// The authorization servers, in configuration order.
    #[must_use]
    pub fn issuers(&self) -> &[Issuer] {
        &self.issuers
    }

    /// The issuer with exactly this identifier.
    #[must_use]
    pub fn issuer(&self, iss: &str) -> Option<&Issuer> {
        self.issuers.iter().find(|issuer| issuer.issuer == iss)
    }

    /// The clock rule every access token is judged by: how far ahead of the
    /// clock `iat`, `nbf` and `auth_time` may be ([`Self::leeway`]) and how
    /// long after `exp` a token is still accepted ([`Self::exp_leeway`]).
    #[must_use]
    pub const fn freshness(&self) -> &FreshnessPolicy {
        &self.freshness
    }

    /// The clock leeway for `iat`, `nbf` and `auth_time`: how far ahead of
    /// the clock each may be.
    #[must_use]
    pub const fn leeway(&self) -> Duration {
        self.freshness.max_skew_ahead()
    }

    /// The leeway for `exp`: how long after it a token is still accepted.
    /// None unless configuration says otherwise.
    #[must_use]
    pub const fn exp_leeway(&self) -> Duration {
        self.freshness.expiry_leeway()
    }

    /// How long a session stays held to DPoP after its last DPoP request.
    #[must_use]
    pub fn session_hold(&self) -> Duration {
        self.session_hold
    }
}

/// What one route demands beyond a valid access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    endpoint: HttpsUri,
    require_dpop: bool,
    max_auth_age: Option<Duration>,
}

impl Route {
    /// A route served at `endpoint`, the URI a DPoP proof's `htu` must name.
    /// It demands nothing else until [`Route::requiring_dpop`] or
    /// [`Route::with_max_auth_age`] says so.
    ///
    /// # Errors
    /// [`ConfigError::Endpoint`] when `endpoint` is not an `https` URI
    /// without query or fragment.
    pub fn new(endpoint: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            endpoint: HttpsUri::parse(endpoint).map_err(|_| ConfigError::Endpoint)?,
            require_dpop: false,
            max_auth_age: None,
        })
    }

    /// The same route with `requireDpop` set: a request without a valid
    /// DPoP proof is refused.
    #[must_use]
    pub fn requiring_dpop(mut self) -> Self {
        self.require_dpop = true;
        self
    }

    /// The same route with `maxAuthAge` set: a request whose sign-in is
    /// older than `max_auth_age` is refused with a step-up challenge
    /// (RFC 9470).
    ///
    /// # Errors
    /// [`ConfigError::MaxAuthAge`] for zero, a fraction of a second, or more
    /// than [`MAX_MAX_AUTH_AGE`].
    pub fn with_max_auth_age(mut self, max_auth_age: Duration) -> Result<Self, ConfigError> {
        if max_auth_age.is_zero()
            || max_auth_age.subsec_nanos() != 0
            || max_auth_age > MAX_MAX_AUTH_AGE
        {
            return Err(ConfigError::MaxAuthAge);
        }
        self.max_auth_age = Some(max_auth_age);
        Ok(self)
    }

    /// The URI a DPoP proof's `htu` must name.
    #[must_use]
    pub fn endpoint(&self) -> &HttpsUri {
        &self.endpoint
    }

    /// Whether the route requires DPoP.
    #[must_use]
    pub fn requires_dpop(&self) -> bool {
        self.require_dpop
    }

    /// The route's `maxAuthAge`, if it sets one.
    #[must_use]
    pub fn max_auth_age(&self) -> Option<Duration> {
        self.max_auth_age
    }
}

/// Whether `text` is 1 to `max` bytes of visible ASCII.
pub(crate) fn printable(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|byte| byte.is_ascii_graphic())
}
