//! Who may call a tool: the resource server's own checks.
//!
//! The connector is the audience of a credential the Token Service minted
//! for one hop. Before it acts it verifies, in this order and without
//! telling the caller which failed: the token's signature under a published
//! working certificate, its issuer and type, its audience (this connector),
//! its presenter, its sender binding (`cnf` equals the thumbprint of the
//! certificate the peer proved), its lifetime, and the scope the tool needs.
//! [`OAuthResourceServer`] does that part.
//!
//! The presenter must be a forwarding gateway named in the entry catalog.
//! The resource server alone would also accept the agent the token was
//! minted for, presenting on its own certificate: the Token Service lets an
//! agent exchange its root for a credential with this connector as audience
//! without a gateway in between. In Release 1a every call reaches a tool
//! through the gateway, where the gates run; a credential that arrives any
//! other way has skipped them and is refused before the token is read. The
//! gateway set lives in [`TokenTrust`] with the roots and working
//! certificates, so a reload replaces all three at once.
//!
//! On top of it this module spends each credential once. A token's `jti` is
//! remembered with the digest of the body it was presented with until the
//! token expires. The same `jti` with the same body is the one retry the
//! gateway may make after an unknown outcome, and passes; the same `jti`
//! with another body is a captured credential spent on a second request,
//! and is refused. A credential the connector has never seen but which was
//! minted for another audience, another pod or another certificate fails
//! before the cache is consulted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use http::HeaderMap;
use http::header::AUTHORIZATION;
use tatarus_core::{
    Jti, Reason, Refusal, ScopeName, Sha256Digest, SpiffeId, Stage, Subject, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::PeerIdentity;
use tatarus_token_service::entry_file::SignedEntryCatalog;
use tatarus_token_service::{OAuthResourceServer, ResourceVerifyError};
use tatarus_trust::TrustRoots;

/// How long after a token's `exp` its `jti` is still remembered, to cover
/// clock skew between the Token Service and this process.
const REPLAY_GRACE_SECS: i64 = 60;

/// The material a verification needs: the pinned trust roots, the Token
/// Service's published working certificates and the forwarding gateways the
/// entry catalog names.
///
/// All of it comes from the deployment, not from the caller, and is
/// replaced as a whole: when the Token Service rotates a working key, and
/// when the catalog adds or removes a gateway.
#[derive(Debug, Clone)]
pub struct TokenTrust {
    /// The deployment's trust roots.
    pub roots: TrustRoots,
    /// The working certificates the Token Service has published.
    pub working_certificates: Vec<Envelope>,
    /// The gateways that may present a credential to this connector.
    pub forwarding_gateways: BTreeSet<SpiffeId>,
}

impl TokenTrust {
    /// Trust in `roots`, `working_certificates` and the forwarding gateways
    /// `catalog` names.
    #[must_use]
    pub fn new(
        roots: TrustRoots,
        working_certificates: Vec<Envelope>,
        catalog: &SignedEntryCatalog,
    ) -> Self {
        Self {
            roots,
            working_certificates,
            forwarding_gateways: catalog.forwarding_gateways().clone(),
        }
    }
}

/// What a verified credential says about the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// The most recent actor from the authenticated delegation.
    pub actor: Option<SpiffeId>,
    /// The delegation tree the call is part of.
    pub txn: Txn,
    /// The token spent on this call.
    pub jti: Jti,
    /// The originating principal.
    pub sub: Subject,
    /// When the token expires.
    pub exp: UnixMillis,
    /// Optional human-approval digest `H` verified and stamped by the Token Service (`#245`).
    pub approval: Option<Sha256Digest>,
}

/// Why a call was not authorised.
///
/// A caller is told the reason code and nothing else. Which check failed is
/// logged at debug level for the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    /// No `Authorization: Bearer` header.
    Unauthenticated,
    /// The token failed verification or binding, or its `jti` was spent on
    /// another request.
    InvalidToken,
    /// The token does not carry the tool's scope.
    InsufficientScope,
    /// The replay cache is full. Fail closed, and tell the caller to retry.
    Overloaded,
}

impl AuthFailure {
    /// The refusal to hand to the caller.
    #[must_use]
    pub fn refusal(self) -> Refusal {
        match self {
            Self::Unauthenticated => Refusal::new(Reason::Unauthenticated, Stage::Authenticate),
            Self::InvalidToken => Refusal::new(Reason::InvalidToken, Stage::VerifyTokens),
            Self::InsufficientScope => Refusal::new(Reason::InsufficientScope, Stage::VerifyTokens),
            Self::Overloaded => {
                Refusal::new(Reason::Overloaded, Stage::Admit).with_retry_after_secs(1)
            }
        }
    }
}

#[derive(Debug, Default)]
struct ReplayCache {
    /// `jti` to the digest of the body it was presented with and when the
    /// entry may be forgotten.
    seen: BTreeMap<Jti, (Sha256Digest, UnixMillis)>,
    /// The same entries ordered by when they may be forgotten, so that a
    /// presentation removes the expired ones and reads nothing else.
    expiry: BTreeSet<(UnixMillis, Jti)>,
}

impl ReplayCache {
    fn forget_expired(&mut self, now: UnixMillis) {
        while let Some((until, _)) = self.expiry.first()
            && *until <= now
        {
            if let Some((_, jti)) = self.expiry.pop_first() {
                self.seen.remove(&jti);
            }
        }
    }

    /// Records the presentation, or says why it is not accepted.
    fn spend(
        &mut self,
        jti: &Jti,
        body: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
        capacity: usize,
    ) -> Result<(), AuthFailure> {
        self.forget_expired(now);
        if let Some((earlier, _)) = self.seen.get(jti) {
            return if *earlier == body {
                Ok(())
            } else {
                Err(AuthFailure::InvalidToken)
            };
        }
        if self.seen.len() >= capacity {
            return Err(AuthFailure::Overloaded);
        }
        self.seen.insert(jti.clone(), (body, until));
        self.expiry.insert((until, jti.clone()));
        Ok(())
    }
}

/// One loaded generation of trust: the material and the resource server
/// configured with its gateway set. Replaced as a unit.
#[derive(Debug)]
struct Loaded {
    trust: TokenTrust,
    resource: OAuthResourceServer,
}

impl Loaded {
    fn new(base: &OAuthResourceServer, trust: TokenTrust) -> Self {
        let resource = base
            .clone()
            .with_forwarding_gateways(trust.forwarding_gateways.iter().cloned());
        Self { trust, resource }
    }
}

/// The connector's authorizer: the resource server's checks plus
/// single-spend of each credential.
#[derive(Debug)]
pub struct Authorizer {
    resource: OAuthResourceServer,
    loaded: RwLock<Arc<Loaded>>,
    replay: Mutex<ReplayCache>,
    replay_capacity: usize,
}

impl Authorizer {
    /// How many spent credentials are remembered at most. Tokens live at most
    /// 60 seconds, so this bounds the rate of distinct credentials one
    /// connector accepts per minute; beyond it the connector fails closed.
    pub const DEFAULT_REPLAY_CAPACITY: usize = 100_000;

    /// An authorizer for the resource `resource` describes, trusting `trust`.
    ///
    /// The forwarding gateways are those in `trust`; any set configured on
    /// `resource` is replaced by them, so that a reload of `trust` is the one
    /// place the set changes.
    #[must_use]
    pub fn new(resource: OAuthResourceServer, trust: TokenTrust) -> Self {
        let loaded = Loaded::new(&resource, trust);
        Self {
            resource,
            loaded: RwLock::new(Arc::new(loaded)),
            replay: Mutex::new(ReplayCache::default()),
            replay_capacity: Self::DEFAULT_REPLAY_CAPACITY,
        }
    }

    /// The same, with a smaller replay cache.
    #[must_use]
    pub fn with_replay_capacity(mut self, capacity: usize) -> Self {
        self.replay_capacity = capacity;
        self
    }

    /// Replaces the trust material and the gateway set together, for a
    /// working-key rotation or a catalog change. Requests in flight finish
    /// under the material they started with; the replay cache is kept, so a
    /// credential spent before the reload stays spent.
    pub fn replace_trust(&self, trust: TokenTrust) {
        let loaded = Arc::new(Loaded::new(&self.resource, trust));
        let mut guard = self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = loaded;
    }

    /// The resource server as constructed, before any gateway set.
    #[must_use]
    pub const fn resource(&self) -> &OAuthResourceServer {
        &self.resource
    }

    /// The gateways currently allowed to present a credential.
    #[must_use]
    pub fn forwarding_gateways(&self) -> BTreeSet<SpiffeId> {
        self.loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .trust
            .forwarding_gateways
            .clone()
    }

    /// Authorises one `tools/call`: the bearer credential in `headers`,
    /// presented by `peer`, must cover `scope`, and is spent on the body with
    /// digest `body`.
    ///
    /// # Errors
    /// [`AuthFailure`], with the reason the caller is told.
    pub fn authorize(
        &self,
        headers: &HeaderMap,
        peer: &PeerIdentity,
        scope: &ScopeName,
        body: Sha256Digest,
        now: UnixMillis,
    ) -> Result<Authorized, AuthFailure> {
        let token = bearer(headers).ok_or(AuthFailure::Unauthenticated)?;
        let loaded = self
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // Only a forwarding gateway presents credentials here (see the module
        // documentation). The agent a credential was minted for is refused on
        // its own certificate even when the token itself would verify.
        if !loaded.trust.forwarding_gateways.contains(peer.spiffe_id()) {
            tracing::debug!(
                peer = %peer.spiffe_id(),
                "credential refused: the presenter is not a forwarding gateway"
            );
            return Err(AuthFailure::InvalidToken);
        }
        let verified = loaded
            .resource
            .verify_mtls_access_token(
                Some(token),
                &loaded.trust.working_certificates,
                &loaded.trust.roots,
                peer,
                Some(scope),
                now,
            )
            .map_err(|error| {
                tracing::debug!(%error, peer = %peer.spiffe_id(), "credential refused");
                match error {
                    ResourceVerifyError::InsufficientScope(_) => AuthFailure::InsufficientScope,
                    ResourceVerifyError::MissingToken
                    | ResourceVerifyError::InvalidToken(_)
                    | ResourceVerifyError::InvalidWorkingKeyCert(_)
                    | ResourceVerifyError::Pin(_)
                    | ResourceVerifyError::IssuerMismatch
                    | ResourceVerifyError::InvalidClientId
                    | ResourceVerifyError::ExpiredOrInvalidWindow
                    | ResourceVerifyError::AudienceMismatch { .. }
                    | ResourceVerifyError::CallerActorMismatch { .. }
                    | ResourceVerifyError::PodInstanceMismatch { .. }
                    | ResourceVerifyError::SenderConstraintMismatch => AuthFailure::InvalidToken,
                }
            })?;
        let claims = verified.claims();
        let exp = UnixMillis::from_secs(claims.exp);
        let until = UnixMillis::from_secs(claims.exp.saturating_add(REPLAY_GRACE_SECS));
        self.replay
            .lock()
            .map_err(|_| AuthFailure::Overloaded)?
            .spend(&claims.jti, body, until, now, self.replay_capacity)?;
        Ok(Authorized {
            actor: claims.act.as_ref().map(|chain| chain.current().clone()),
            txn: claims.txn.clone(),
            jti: claims.jti.clone(),
            sub: claims.sub.clone(),
            exp,
            approval: claims.approval,
        })
    }
}

/// The bearer token in `Authorization`, if the header is exactly one
/// `Bearer <token>` with a token of printable ASCII.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    let (scheme, token) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim_matches(' ');
    if token.is_empty()
        || token.len() > tatarus_token_service::MAX_COMPACT_TOKEN_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    Some(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn digest(tag: &[u8]) -> Sha256Digest {
        tatarus_crypto::sha256(tag)
    }

    fn jti(n: u8) -> Jti {
        Jti::parse(&format!("5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d{n:02x}00"))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn a_credential_is_spent_once_per_body() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let until = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(cache.spend(&jti(1), digest(b"a"), until, now, 10), Ok(()));
        // The retry of the same dispatch passes.
        assert_eq!(cache.spend(&jti(1), digest(b"a"), until, now, 10), Ok(()));
        // The same credential on another body is refused.
        assert_eq!(
            cache.spend(&jti(1), digest(b"b"), until, now, 10),
            Err(AuthFailure::InvalidToken)
        );
        // After the entry is forgotten the credential has expired anyway,
        // and the resource server refuses it before the cache is asked.
        let later = until.plus(std::time::Duration::from_secs(1));
        assert_eq!(cache.spend(&jti(1), digest(b"b"), until, later, 10), Ok(()));
    }

    #[test]
    fn a_full_cache_fails_closed_until_entries_expire() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let until = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(cache.spend(&jti(1), digest(b"a"), until, now, 2), Ok(()));
        assert_eq!(cache.spend(&jti(2), digest(b"a"), until, now, 2), Ok(()));
        assert_eq!(
            cache.spend(&jti(3), digest(b"a"), until, now, 2),
            Err(AuthFailure::Overloaded)
        );
        let later = until.plus(std::time::Duration::from_secs(1));
        assert_eq!(cache.spend(&jti(3), digest(b"a"), until, later, 2), Ok(()));
    }

    #[test]
    fn expiry_removes_exactly_the_entries_that_are_due() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let soon = now.plus(std::time::Duration::from_secs(30));
        let late = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(cache.spend(&jti(1), digest(b"a"), soon, now, 10), Ok(()));
        assert_eq!(cache.spend(&jti(2), digest(b"a"), late, now, 10), Ok(()));
        assert_eq!(cache.spend(&jti(3), digest(b"a"), soon, now, 10), Ok(()));
        assert_eq!(cache.seen.len(), 3);
        assert_eq!(cache.expiry.len(), 3);
        // At `soon` the two entries due then go; the late one stays, and the
        // index and the map agree.
        cache.forget_expired(soon);
        assert_eq!(cache.seen.len(), 1);
        assert_eq!(cache.expiry.len(), 1);
        assert!(cache.seen.contains_key(&jti(2)));
        assert_eq!(
            cache.spend(&jti(2), digest(b"b"), late, soon, 10),
            Err(AuthFailure::InvalidToken)
        );
        cache.forget_expired(late);
        assert!(cache.seen.is_empty());
        assert!(cache.expiry.is_empty());
    }

    #[test]
    fn the_bearer_header_is_read_strictly() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer(&headers), None);
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer abc.def.ghi"),
        );
        assert_eq!(bearer(&headers), Some("abc.def.ghi"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("bearer   abc"));
        assert_eq!(bearer(&headers), Some("abc"));
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert_eq!(bearer(&headers), None);
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer"));
        assert_eq!(bearer(&headers), None);
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer a b"));
        assert_eq!(bearer(&headers), None);
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
        headers.append(AUTHORIZATION, HeaderValue::from_static("Bearer def"));
        assert_eq!(bearer(&headers), None);
    }

    #[test]
    fn failures_map_to_fixed_refusals() {
        assert_eq!(AuthFailure::Unauthenticated.refusal().http_status(), 401);
        assert_eq!(AuthFailure::InvalidToken.refusal().http_status(), 401);
        assert_eq!(AuthFailure::InsufficientScope.refusal().http_status(), 403);
        let overloaded = AuthFailure::Overloaded.refusal();
        assert_eq!(overloaded.retry_after_secs, Some(1));
    }
}
