//! Who may call a tool: the resource server's own checks.
//!
//! The connector is the audience of a credential the Token Service minted
//! for one hop. Before it acts it verifies, in this order and without
//! telling the caller which failed: the token's signature under a published
//! working certificate, its issuer and type, its audience (this connector),
//! its presenter (the peer on the connection, by SPIFFE ID and pod instance,
//! or a registered forwarding gateway), its sender binding (`cnf` equals the
//! thumbprint of the certificate the peer proved), its lifetime, and the
//! scope the tool needs. [`OAuthResourceServer`] does that part.
//!
//! On top of it this module spends each credential once. A token's `jti` is
//! remembered with the digest of the body it was presented with until the
//! token expires. The same `jti` with the same body is the one retry the
//! gateway may make after an unknown outcome, and passes; the same `jti`
//! with another body is a captured credential spent on a second request,
//! and is refused. A credential the connector has never seen but which was
//! minted for another audience, another pod or another certificate fails
//! before the cache is consulted.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use http::HeaderMap;
use http::header::AUTHORIZATION;
use tatarus_core::{
    Jti, Reason, Refusal, ScopeName, Sha256Digest, Stage, Subject, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_net::PeerIdentity;
use tatarus_token_service::{OAuthResourceServer, ResourceVerifyError};
use tatarus_trust::TrustRoots;

/// How long after a token's `exp` its `jti` is still remembered, to cover
/// clock skew between the Token Service and this process.
const REPLAY_GRACE_SECS: i64 = 60;

/// The material a verification needs: the pinned trust roots and the
/// Token Service's published working certificates.
///
/// Both come from the deployment, not from the caller. They are replaced as
/// a whole when the Token Service rotates a working key.
#[derive(Debug, Clone)]
pub struct TokenTrust {
    /// The deployment's trust roots.
    pub roots: TrustRoots,
    /// The working certificates the Token Service has published.
    pub working_certificates: Vec<Envelope>,
}

/// What a verified credential says about the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// The delegation tree the call is part of.
    pub txn: Txn,
    /// The token spent on this call.
    pub jti: Jti,
    /// The originating principal.
    pub sub: Subject,
    /// When the token expires.
    pub exp: UnixMillis,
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
}

impl ReplayCache {
    fn forget_expired(&mut self, now: UnixMillis) {
        self.seen.retain(|_, (_, until)| *until > now);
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
        Ok(())
    }
}

/// The connector's authorizer: the resource server's checks plus
/// single-spend of each credential.
#[derive(Debug)]
pub struct Authorizer {
    resource: OAuthResourceServer,
    trust: RwLock<Arc<TokenTrust>>,
    replay: Mutex<ReplayCache>,
    replay_capacity: usize,
}

impl Authorizer {
    /// How many spent credentials are remembered at most. Tokens live at most
    /// 60 seconds, so this bounds the rate of distinct credentials one
    /// connector accepts per minute; beyond it the connector fails closed.
    pub const DEFAULT_REPLAY_CAPACITY: usize = 100_000;

    /// An authorizer for the resource `resource` describes, trusting `trust`.
    #[must_use]
    pub fn new(resource: OAuthResourceServer, trust: TokenTrust) -> Self {
        Self {
            resource,
            trust: RwLock::new(Arc::new(trust)),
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

    /// Replaces the trust material, for a working-key rotation. Requests in
    /// flight finish under the material they started with.
    pub fn replace_trust(&self, trust: TokenTrust) {
        let mut guard = self
            .trust
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(trust);
    }

    /// The resource server.
    #[must_use]
    pub const fn resource(&self) -> &OAuthResourceServer {
        &self.resource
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
        let trust = self
            .trust
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let verified = self
            .resource
            .verify_mtls_access_token(
                Some(token),
                &trust.working_certificates,
                &trust.roots,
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
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .spend(&claims.jti, body, until, now, self.replay_capacity)?;
        Ok(Authorized {
            txn: claims.txn.clone(),
            jti: claims.jti.clone(),
            sub: claims.sub.clone(),
            exp,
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
