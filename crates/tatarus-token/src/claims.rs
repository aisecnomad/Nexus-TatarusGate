//! The delegation-token claim set.

use serde::{Deserialize, Serialize};
use tatarus_core::{Jti, KeyId, Namespace, ResourceUri, StateIsolation, Subject, Txn, UnixMillis};

/// The maximum lifetime of a delegation token: 60 seconds.
pub(crate) const MAX_TOKEN_LIFETIME_MS: i64 = 60_000;

/// The maximum hop budget a root token may carry.
pub(crate) const MAX_HOP_BUDGET: u8 = 3;

/// The claims of a delegation token.
///
/// A value of this type exists only when every field has been checked. The
/// fields are private; the only paths that produce one are
/// [`TokenMint`](super::TokenMint), [`TokenExchange`](super::TokenExchange)
/// and [`TokenVerifier`](super::TokenVerifier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationClaims {
    pub(crate) jti: Jti,
    pub(crate) iss: String,
    pub(crate) sub: Subject,
    pub(crate) aud: ResourceUri,
    pub(crate) iat: i64,
    pub(crate) exp: i64,
    pub(crate) txn: Txn,
    pub(crate) ns: Namespace,
    pub(crate) hops_remaining: u8,
    pub(crate) cnf_jkt: KeyId,
    pub(crate) state_isolation: StateIsolation,
}

impl DelegationClaims {
    /// The unique token identifier.
    #[must_use]
    pub fn jti(&self) -> &Jti { &self.jti }

    /// The issuer.
    #[must_use]
    pub fn iss(&self) -> &str { &self.iss }

    /// Who started the delegation tree.
    #[must_use]
    pub fn sub(&self) -> &Subject { &self.sub }

    /// The single resource URI this token authorises.
    #[must_use]
    pub fn aud(&self) -> &ResourceUri { &self.aud }

    /// Issued-at time in seconds since the epoch.
    #[must_use]
    pub fn iat(&self) -> i64 { self.iat }

    /// Expiry time in seconds since the epoch.
    #[must_use]
    pub fn exp(&self) -> i64 { self.exp }

    /// The root delegation-tree ID.
    #[must_use]
    pub fn txn(&self) -> &Txn { &self.txn }

    /// The tenant namespace.
    #[must_use]
    pub fn ns(&self) -> &Namespace { &self.ns }

    /// Remaining agentic hops.
    #[must_use]
    pub fn hops_remaining(&self) -> u8 { self.hops_remaining }

    /// The JWK thumbprint the presenter must prove.
    #[must_use]
    pub fn cnf_jkt(&self) -> &KeyId { &self.cnf_jkt }

    /// State-isolation mode.
    #[must_use]
    pub fn state_isolation(&self) -> StateIsolation { self.state_isolation }

    /// Lifetime in seconds.
    #[must_use]
    pub fn lifetime_secs(&self) -> i64 { self.exp.saturating_sub(self.iat) }

    /// Whether the token's audience matches a given resource.
    #[must_use]
    pub fn audience_matches(&self, resource: &ResourceUri) -> bool { self.aud == *resource }

    /// Whether the token is expired given a current timestamp.
    #[must_use]
    pub fn is_expired(&self, now: &UnixMillis) -> bool {
        let now_secs = now.0.checked_div(1000).unwrap_or(i64::MAX);
        now_secs >= self.exp
    }
}
