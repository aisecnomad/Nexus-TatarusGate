//! What configuration pins: for each issuer, its tenant, its keys, the
//! identity providers it may speak for and the events it may send.
//!
//! Everything here is checked when the configuration is built, so a
//! configuration that could not be enforced is refused at load time and never
//! half-applied at the first event.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use tatarus_core::{KeyId, Namespace};
use tatarus_crypto::{PublicKey, RsaPublicKey, SignatureAlgorithm};

/// The most issuers one receiver accepts.
pub const MAX_ISSUERS: usize = 64;
/// The most keys one issuer may pin at a time: enough for a rotation that
/// overlaps the old key, the new one and a spare.
pub const MAX_KEYS_PER_ISSUER: usize = 8;
/// The most identity providers one issuer may speak for.
pub const MAX_SUBJECT_ISSUERS: usize = 8;
/// The most event types one issuer may send.
pub const MAX_EVENT_TYPES: usize = 16;
/// The longest issuer, audience or subject-issuer string, in bytes.
pub const MAX_URI_LEN: usize = 512;
/// The longest event type URI, in bytes.
pub const MAX_EVENT_TYPE_LEN: usize = 256;
/// The window inside which a token's `iat` must fall unless the issuer sets
/// its own: one day. A transmitter retries a delivery with the same token, so
/// the window must cover its retry horizon and the longest outage of this
/// receiver, its subject mapping or its list that a revocation should
/// survive; a token refused as stale is a revocation lost.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// The longest window an issuer may set: one week.
pub const MAX_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The longest `kid` that can be pinned, in bytes.
pub const MAX_KID_LEN: usize = 256;
/// How many entries an issuer may write per minute unless configuration
/// says otherwise. A burst of this size is absorbed at once; beyond it the
/// receiver answers `503` and the transmitter retries, so a mass revocation
/// is slowed, not lost, and a stolen issuer key cannot fill the list faster.
pub const DEFAULT_WRITES_PER_MINUTE: u32 = 600;
/// The most writes per minute an issuer may be allowed.
pub const MAX_WRITES_PER_MINUTE: u32 = 100_000;
/// The shortest window an issuer may set.
pub const MIN_MAX_AGE: Duration = Duration::from_secs(60);
/// How far in the future a token's `iat` may be, for clock skew, unless the
/// receiver sets its own.
pub const DEFAULT_FUTURE_SKEW: Duration = Duration::from_secs(60);
/// The most clock skew a receiver may allow.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);

/// Why a configuration was refused. No variant quotes configuration text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The audience is empty, too long, or holds a character that is not
    /// visible ASCII.
    #[error("the receiver's audience is not a printable string of at most 512 bytes")]
    Audience,
    /// There is no issuer, or more than [`MAX_ISSUERS`].
    #[error("the receiver must accept between 1 and 64 issuers")]
    IssuerCount,
    /// An issuer string is empty, too long or not visible ASCII.
    #[error("an issuer is not a printable string of at most 512 bytes")]
    Issuer,
    /// Two issuers have the same `iss` or the same name.
    #[error("two issuers share an issuer string or a name")]
    DuplicateIssuer,
    /// An issuer pins no key, or more than [`MAX_KEYS_PER_ISSUER`].
    #[error("an issuer must pin between 1 and 8 keys")]
    KeyCount,
    /// An issuer pins several keys and one of them has no `kid`, so a token
    /// could not say which key signed it.
    #[error("an issuer that pins several keys must give each a kid")]
    KidRequired,
    /// Two keys of one issuer share a `kid`, or one key is pinned twice.
    #[error("two keys of an issuer share a kid or are the same key")]
    DuplicateKey,
    /// A `kid` is empty, longer than 256 bytes, or not visible ASCII.
    #[error("a kid is not a printable string of at most 256 bytes")]
    Kid,
    /// The write budget is zero or above [`MAX_WRITES_PER_MINUTE`].
    #[error("an issuer's write budget must be between 1 and 100,000 a minute")]
    WriteBudget,
    /// A key that is not RS256 or ES256, including an Ed25519 key placed in
    /// the `Es256` variant directly. ADR 0004 admits RS256 and ES256 for
    /// identity-provider tokens and nothing else.
    #[error("an issuer key is neither RS256 nor ES256")]
    KeyAlgorithm,
    /// An issuer speaks for no identity provider, or for more than
    /// [`MAX_SUBJECT_ISSUERS`], or one of them is not a printable string.
    #[error("an issuer must speak for between 1 and 8 identity providers, each a printable string")]
    SubjectIssuers,
    /// An issuer accepts no event type, or more than [`MAX_EVENT_TYPES`], or
    /// one of them is not a printable string of at most 256 bytes, or one is
    /// listed twice.
    #[error("an issuer must accept between 1 and 16 distinct event types, each a printable string")]
    EventTypes,
    /// The window for `iat` is outside one minute to one week.
    #[error("an issuer's window for iat must be between one minute and one week")]
    MaxAge,
    /// The allowed clock skew is more than five minutes.
    #[error("the allowed clock skew must be at most five minutes")]
    FutureSkew,
}

/// The operator's short name for an issuer. It appears in logs and in the
/// owner of each revocation entry the issuer causes, so it is never the
/// issuer's URL: an RFC 1123 label, 1 to 63 characters of lowercase letters,
/// digits and inner hyphens, such as `okta-prod`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IssuerName(String);

impl IssuerName {
    /// Parses a name.
    ///
    /// # Errors
    /// Returns [`ConfigError::Issuer`] for a name that is not an RFC 1123
    /// label.
    pub fn parse(name: &str) -> Result<Self, ConfigError> {
        let bytes = name.as_bytes();
        let ok = (1..=63).contains(&bytes.len())
            && bytes.iter().enumerate().all(|(index, byte)| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || (*byte == b'-' && index != 0 && index.saturating_add(1) != bytes.len())
            });
        if ok {
            Ok(Self(name.to_owned()))
        } else {
            Err(ConfigError::Issuer)
        }
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IssuerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for IssuerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IssuerName({})", self.0)
    }
}

/// What an accepted event did to the user, recorded with the revocation
/// entry. Every cause revokes the user's trees; they differ in the reason
/// they record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Cause {
    /// The identity provider revoked a session of the user. The
    /// specification revokes every live tree of the user, not only those of
    /// that session: "When the IdP revokes a session or deactivates a user,
    /// every live tree for that sub is revoked."
    SessionRevoked,
    /// The identity provider disabled or deactivated the user.
    UserDisabled,
    /// The identity provider deleted the user.
    UserDeleted,
}

impl Cause {
    /// The reason code written into the revocation entry.
    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::SessionRevoked => "idp_session_revoked",
            Self::UserDisabled => "idp_user_disabled",
            Self::UserDeleted => "idp_user_deleted",
        }
    }
}

/// A key an identity provider signs its events with. ADR 0004 admits RS256
/// and ES256 for identity-provider tokens, and the algorithm is the key's,
/// never the token's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerKey {
    /// An RSA key, for RS256.
    Rs256(RsaPublicKey),
    /// A P-256 key, for ES256.
    Es256(PublicKey),
}

impl IssuerKey {
    /// Wraps an elliptic-curve key.
    ///
    /// # Errors
    /// Returns [`ConfigError::KeyAlgorithm`] for a key that is not P-256: an
    /// Ed25519 key signs the product's own statements, not an identity
    /// provider's tokens.
    pub fn es256(key: PublicKey) -> Result<Self, ConfigError> {
        match key.algorithm() {
            SignatureAlgorithm::Es256 => Ok(Self::Es256(key)),
            SignatureAlgorithm::Ed25519 => Err(ConfigError::KeyAlgorithm),
        }
    }

    /// The JOSE name of the key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::Rs256(_) => "RS256",
            Self::Es256(_) => "ES256",
        }
    }

    /// The RFC 7638 thumbprint of the key.
    #[must_use]
    pub fn thumbprint(&self) -> KeyId {
        match self {
            Self::Rs256(key) => key.key_id(),
            Self::Es256(key) => key.key_id(),
        }
    }
}

/// A key pinned for an issuer, with the `kid` its tokens name it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    /// The `kid` the issuer writes in the header of a token signed with this
    /// key, exactly: 1 to 256 bytes of visible ASCII, so that identifiers in
    /// standard base64 (with `/`, `+` and `=`) can be pinned. Required when
    /// the issuer pins more than one key.
    pub kid: Option<String>,
    /// The key.
    pub key: IssuerKey,
}

/// What a token's `kid` selects among an issuer's pinned keys.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KeySelection<'k> {
    /// The key to check the signature with.
    Key(&'k IssuerKey),
    /// The header names a `kid` the issuer has not pinned: a rotation the
    /// configuration has not caught up with, or a forgery. Nothing is
    /// believed; the transmitter is asked to retry.
    NotPinned,
    /// The issuer pins several keys and the header names none.
    KidMissing,
}

/// One issuer as the operator writes it, before it is checked.
#[derive(Debug, Clone)]
pub struct IssuerSpec {
    /// The exact `iss` of the issuer's tokens.
    pub issuer: String,
    /// The operator's short name for the issuer.
    pub name: IssuerName,
    /// The one tenant whose users this issuer's events revoke. A token never
    /// names its tenant: it comes from here.
    pub tenant: Namespace,
    /// The keys the issuer signs with.
    pub keys: Vec<PinnedKey>,
    /// The exact `iss` values of the identity providers whose users this
    /// issuer may name: the issuer of the access tokens the users present at
    /// the edge. Often the same string as [`IssuerSpec::issuer`], but not
    /// always: an Okta organisation's events and its authorisation server's
    /// tokens have different issuers.
    pub subject_issuers: Vec<String>,
    /// The event types the issuer may send, each as its exact URI, and what
    /// each one records.
    pub events: Vec<(String, Cause)>,
    /// The window inside which a token's `iat` must fall, if not
    /// [`DEFAULT_MAX_AGE`].
    pub max_age: Option<Duration>,
    /// How many entries the issuer may write per minute, if not
    /// [`DEFAULT_WRITES_PER_MINUTE`].
    pub writes_per_minute: Option<u32>,
}

/// An issuer that passed every check.
#[derive(Debug, Clone)]
pub struct Issuer {
    issuer: String,
    name: IssuerName,
    tenant: Namespace,
    keys: Vec<PinnedKey>,
    subject_issuers: BTreeSet<String>,
    events: BTreeMap<String, Cause>,
    max_age: Duration,
    writes_per_minute: u32,
}

impl Issuer {
    /// The exact `iss` of the issuer's tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The operator's short name for the issuer.
    #[must_use]
    pub fn name(&self) -> &IssuerName {
        &self.name
    }

    /// The tenant whose users the issuer's events revoke.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// The window inside which a token's `iat` must fall.
    #[must_use]
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    /// How many entries the issuer may write per minute.
    #[must_use]
    pub fn writes_per_minute(&self) -> u32 {
        self.writes_per_minute
    }

    /// What an event of this type records, if the issuer may send it.
    #[must_use]
    pub fn cause_of(&self, event_type: &str) -> Option<Cause> {
        self.events.get(event_type).copied()
    }

    /// Whether the issuer may name users of the identity provider `issuer`.
    #[must_use]
    pub fn speaks_for(&self, issuer: &str) -> bool {
        self.subject_issuers.contains(issuer)
    }

    /// The key a token's header selects.
    ///
    /// With one pinned key and no `kid` on it, that key is chosen whatever
    /// the header says, because there is no other to choose. Otherwise the
    /// header must carry a `kid`, and it must equal the `kid` of a pinned
    /// key.
    pub(crate) fn select_key(&self, kid: Option<&str>) -> KeySelection<'_> {
        if let [only] = self.keys.as_slice()
            && only.kid.is_none()
        {
            return KeySelection::Key(&only.key);
        }
        let Some(kid) = kid else {
            return KeySelection::KidMissing;
        };
        self.keys
            .iter()
            .find(|pinned| pinned.kid.as_deref() == Some(kid))
            .map_or(KeySelection::NotPinned, |pinned| {
                KeySelection::Key(&pinned.key)
            })
    }

    fn check(spec: IssuerSpec) -> Result<Self, ConfigError> {
        if !printable(&spec.issuer, MAX_URI_LEN) {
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
            // The `Es256` variant is public, so a key placed in it directly
            // is checked here too: an Ed25519 key would otherwise accept
            // EdDSA tokens, which ADR 0004 does not admit.
            if let IssuerKey::Es256(key) = &pinned.key
                && key.algorithm() != SignatureAlgorithm::Es256
            {
                return Err(ConfigError::KeyAlgorithm);
            }
            if let Some(kid) = &pinned.kid {
                if !printable(kid, MAX_KID_LEN) {
                    return Err(ConfigError::Kid);
                }
                if !kids.insert(kid.clone()) {
                    return Err(ConfigError::DuplicateKey);
                }
            }
            if !thumbprints.insert(pinned.key.thumbprint().as_str().to_owned()) {
                return Err(ConfigError::DuplicateKey);
            }
        }
        if spec.subject_issuers.is_empty()
            || spec.subject_issuers.len() > MAX_SUBJECT_ISSUERS
            || spec
                .subject_issuers
                .iter()
                .any(|issuer| !printable(issuer, MAX_URI_LEN))
        {
            return Err(ConfigError::SubjectIssuers);
        }
        let subject_issuers: BTreeSet<String> = spec.subject_issuers.into_iter().collect();
        if spec.events.is_empty() || spec.events.len() > MAX_EVENT_TYPES {
            return Err(ConfigError::EventTypes);
        }
        let mut events = BTreeMap::new();
        for (event_type, cause) in spec.events {
            if !printable(&event_type, MAX_EVENT_TYPE_LEN)
                || events.insert(event_type, cause).is_some()
            {
                return Err(ConfigError::EventTypes);
            }
        }
        let max_age = spec.max_age.unwrap_or(DEFAULT_MAX_AGE);
        if !(MIN_MAX_AGE..=MAX_MAX_AGE).contains(&max_age) {
            return Err(ConfigError::MaxAge);
        }
        let writes_per_minute = spec.writes_per_minute.unwrap_or(DEFAULT_WRITES_PER_MINUTE);
        if !(1..=MAX_WRITES_PER_MINUTE).contains(&writes_per_minute) {
            return Err(ConfigError::WriteBudget);
        }
        Ok(Self {
            issuer: spec.issuer,
            name: spec.name,
            tenant: spec.tenant,
            keys: spec.keys,
            subject_issuers,
            events,
            max_age,
            writes_per_minute,
        })
    }
}

/// What the receiver accepts: its own audience, the issuers it trusts and
/// the clock skew it allows.
#[derive(Debug, Clone)]
pub struct ReceiverConfig {
    audience: String,
    issuers: BTreeMap<String, Issuer>,
    future_skew: Duration,
}

impl ReceiverConfig {
    /// Checks and builds a configuration with the default clock skew,
    /// [`DEFAULT_FUTURE_SKEW`].
    ///
    /// # Errors
    /// Returns the first [`ConfigError`] found.
    pub fn new(audience: &str, issuers: Vec<IssuerSpec>) -> Result<Self, ConfigError> {
        Self::with_future_skew(audience, issuers, DEFAULT_FUTURE_SKEW)
    }

    /// Checks and builds a configuration with the given clock skew.
    ///
    /// # Errors
    /// Returns the first [`ConfigError`] found.
    pub fn with_future_skew(
        audience: &str,
        issuers: Vec<IssuerSpec>,
        future_skew: Duration,
    ) -> Result<Self, ConfigError> {
        if !printable(audience, MAX_URI_LEN) {
            return Err(ConfigError::Audience);
        }
        if future_skew > MAX_FUTURE_SKEW {
            return Err(ConfigError::FutureSkew);
        }
        if issuers.is_empty() || issuers.len() > MAX_ISSUERS {
            return Err(ConfigError::IssuerCount);
        }
        let mut names = BTreeSet::new();
        let mut checked = BTreeMap::new();
        for spec in issuers {
            let issuer = Issuer::check(spec)?;
            if !names.insert(issuer.name.clone()) {
                return Err(ConfigError::DuplicateIssuer);
            }
            if checked.insert(issuer.issuer.clone(), issuer).is_some() {
                return Err(ConfigError::DuplicateIssuer);
            }
        }
        Ok(Self {
            audience: audience.to_owned(),
            issuers: checked,
            future_skew,
        })
    }

    /// This receiver's audience: a token must name it in `aud`.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The clock skew allowed for `iat`.
    #[must_use]
    pub fn future_skew(&self) -> Duration {
        self.future_skew
    }

    /// The issuer whose tokens carry this exact `iss`.
    #[must_use]
    pub fn issuer(&self, iss: &str) -> Option<&Issuer> {
        self.issuers.get(iss)
    }
}

/// Whether `text` is 1 to `max` bytes of visible ASCII: no space, no control
/// character and nothing outside ASCII, so that two strings that look equal
/// are equal.
pub(crate) fn printable(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}
