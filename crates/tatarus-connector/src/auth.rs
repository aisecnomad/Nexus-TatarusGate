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
//! The signed operation must match this exact tool call, the connector's
//! deployed decision versions, the named actor's grant and the served pin.
//! Writes also require approval and an enforced resource version. The checks
//! precede even the first spend. The replay cache retains the token's
//! `jti` and request digest through its expiry. A repeated read is refused.
//! An exact write retry may only retrieve the matching commit record.
//! A different body always fails, even if the original never reached us.
//! The cache is in memory and belongs to one process. Across a restart, and
//! between two connectors, the backend refuses an operation that is used up
//! ([`BackendPort`](crate::BackendPort)).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use http::HeaderMap;
use http::header::AUTHORIZATION;
use tatarus_core::{
    Jti, Namespace, OperationId, PodUid, Reason, Refusal, ScopeName, Sha256Digest, SpiffeId, Stage,
    Subject, Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::sha256;
use tatarus_net::PeerIdentity;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_token::DelegationClaims;
use tatarus_token_service::entry_file::SignedEntryCatalog;
use tatarus_token_service::{OAuthResourceServer, ResourceVerifyError};
use tatarus_trust::TrustRoots;

use crate::backend::WriteContext;
use crate::tools::Tool;

mod delegation;

/// How long after a token's `exp` its `jti` is still remembered, to cover
/// clock skew between the Token Service and this process.
const REPLAY_GRACE_SECS: i64 = 60;

/// Exact versions accepted by this deployment, rotated with its catalog.
/// These come from the connector operator independently of the request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionVersions {
    /// The signed Registry used by the Engine, separate from the entry catalog.
    pub registry_version: u64,
    /// The platform floor and all applicable team bundles.
    pub policy_bundle_versions: BTreeMap<Namespace, u64>,
}

impl DecisionVersions {
    /// A decision must have a Registry and at least the platform floor.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.registry_version > 0
            && self.policy_bundle_versions.len() <= 32
            && self
                .policy_bundle_versions
                .keys()
                .any(|ns| ns.as_str() == "platform")
            && self
                .policy_bundle_versions
                .values()
                .all(|version| *version > 0)
    }
}

/// The pinned trust roots, working certificates, signed entry catalog and
/// accepted decision versions. A deployment replaces all of them together.
#[derive(Debug, Clone)]
pub struct TokenTrust {
    /// The deployment's trust roots.
    pub roots: TrustRoots,
    /// The working certificates the Token Service has published.
    pub working_certificates: Vec<Envelope>,
    /// The gateways that may present a credential to this connector.
    pub forwarding_gateways: BTreeSet<SpiffeId>,
    catalog: SignedEntryCatalog,
    /// The versions independently deployed at this connector.
    pub versions: DecisionVersions,
}

impl TokenTrust {
    /// Load the connector's trust and decision pins as one generation.
    #[must_use]
    pub fn new(
        roots: TrustRoots,
        working_certificates: Vec<Envelope>,
        catalog: &SignedEntryCatalog,
        versions: DecisionVersions,
    ) -> Self {
        Self {
            roots,
            working_certificates,
            forwarding_gateways: catalog.forwarding_gateways().clone(),
            catalog: catalog.clone(),
            versions,
        }
    }

    // Invoked only on JWT claims verified by the loaded resource server.
    fn check_operation(
        &self,
        claims: &DelegationClaims,
        tool: Tool,
        scope: &ScopeName,
        body: Sha256Digest,
    ) -> Result<Authorized, AuthFailure> {
        let op = claims.operation.as_ref().ok_or(AuthFailure::InvalidToken)?;
        let actor = claims.act.as_ref().ok_or(AuthFailure::InvalidToken)?;
        let agent = self
            .catalog
            .agent_by_spiffe(actor.current())
            .ok_or(AuthFailure::InvalidToken)?;
        let backend = self
            .catalog
            .backend_by_name(&op.backend)
            .ok_or(AuthFailure::InvalidToken)?;
        let definition = tatarus_canon::from_serde_json(&tool.definition())
            .map_err(|_| AuthFailure::InvalidToken)?;
        let pin = pin_tool_definition(&definition).map_err(|_| AuthFailure::InvalidToken)?;
        if op.request_digest != body
            || op.tool.as_str() != tool.name()
            || op.tool_pin != pin.digest
            || op.intent_digest == Sha256Digest::from_bytes([0; 32])
            || backend.resource_uri != claims.aud
            || claims.scope.names().count() != 1
            || !backend.supported_scopes.contains(scope)
            || agent.name != claims.client_id
            || !agent
                .allowed_targets
                .get(&op.backend)
                .is_some_and(|allowed| allowed.contains(scope))
            || !self.versions.is_valid()
            || op.registry_version != self.versions.registry_version
            || op.policy_bundle_versions != self.versions.policy_bundle_versions
        {
            return Err(AuthFailure::InvalidToken);
        }

        let exp = UnixMillis::from_secs(claims.exp);
        let write = match tool {
            Tool::GetRecord => None,
            Tool::AnnotateRecord => Some(WriteContext::new(
                op.operation_id.clone(),
                claims.approval.ok_or(AuthFailure::InvalidToken)?,
                op.expected_preview.ok_or(AuthFailure::InvalidToken)?,
                body,
                exp,
            )),
        };
        let until = UnixMillis::from_secs(claims.exp.saturating_add(REPLAY_GRACE_SECS));
        Ok(Authorized {
            actor: Some(actor.current().clone()),
            pod: claims.pod_uid.clone(),
            tenant: backend.namespace.clone(),
            binding: op.clone(),
            approval: claims.approval,
            operation: op.operation_id.clone(),
            txn: claims.txn.clone(),
            jti: claims.jti.clone(),
            sub: claims.sub.clone(),
            exp,
            write,
            resolve_only: false,
            request_digest: body,
            replay_until: until,
        })
    }
}

/// What a verified credential says about the call.
#[derive(Debug)]
pub struct Authorized {
    /// The most recent actor from the authenticated delegation.
    pub actor: Option<SpiffeId>,
    pub(crate) pod: PodUid,
    pub(crate) tenant: Namespace,
    pub(crate) binding: tatarus_token::OperationEnvelope,
    /// The one operation named by the verified intent.
    pub operation: OperationId,
    /// The delegation tree the call is part of.
    pub txn: Txn,
    /// The token spent on this call.
    pub jti: Jti,
    /// The originating principal.
    pub sub: Subject,
    /// When the token expires.
    pub exp: UnixMillis,
    /// Human approval verified by the Token Service, required for writes.
    pub approval: Option<Sha256Digest>,
    pub(crate) write: Option<WriteContext>,
    pub(crate) resolve_only: bool,
    pub(crate) request_digest: Sha256Digest,
    pub(crate) replay_until: UnixMillis,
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

impl From<AuthFailure> for Refusal {
    fn from(failure: AuthFailure) -> Self {
        failure.refusal()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spend {
    First,
    Repeat,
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

    #[cfg(test)]
    fn spend(
        &mut self,
        jti: &Jti,
        body: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
        capacity: usize,
    ) -> Result<Spend, AuthFailure> {
        self.spend_if(jti, body, until, now, capacity, || Ok(()))
    }

    // Caller holds the replay lock. Complete the last fallible step before
    // inserting either index. A repeat only looks up the existing effect.
    fn spend_if<E: From<AuthFailure>>(
        &mut self,
        jti: &Jti,
        body: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
        capacity: usize,
        before_first: impl FnOnce() -> Result<(), E>,
    ) -> Result<Spend, E> {
        self.forget_expired(now);
        if let Some((earlier, _)) = self.seen.get(jti) {
            return if *earlier == body {
                Ok(Spend::Repeat)
            } else {
                Err(AuthFailure::InvalidToken.into())
            };
        }
        if self.seen.len() >= capacity {
            return Err(AuthFailure::Overloaded.into());
        }
        before_first()?;
        self.seen.insert(jti.clone(), (body, until));
        self.expiry.insert((until, jti.clone()));
        Ok(Spend::First)
    }

    fn unspend(&mut self, jti: &Jti, body: Sha256Digest, until: UnixMillis) -> bool {
        if self.seen.get(jti) == Some(&(body, until)) {
            self.seen.remove(jti);
            self.expiry.remove(&(until, jti.clone()));
            true
        } else {
            false
        }
    }
}

/// Why a live trust reload was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustReloadError {
    /// The reloaded roots belong to a different trust domain.
    #[error("trust domain changed from {loaded} to {candidate}")]
    TrustDomainChanged {
        /// Currently loaded trust domain.
        loaded: String,
        /// Candidate trust domain.
        candidate: String,
    },
    /// The candidate trust-roots version regressed below the loaded version.
    #[error("trust roots version regressed from {loaded} to {candidate}")]
    RootsVersionRegression {
        /// Currently loaded version.
        loaded: u64,
        /// Candidate version.
        candidate: u64,
    },
    /// The candidate trust roots reused the loaded version with different content (`R2-L4`).
    #[error("trust roots reused version {version} with different content")]
    RootsEquivocation {
        /// Conflicting version number.
        version: u64,
    },
    /// The candidate entry-catalog version regressed below the loaded version.
    #[error("entry catalog version regressed from {loaded} to {candidate}")]
    CatalogVersionRegression {
        /// Currently loaded version.
        loaded: u64,
        /// Candidate version.
        candidate: u64,
    },
    /// The candidate entry catalog reused the loaded version with different content (`R2-L4`).
    #[error("entry catalog reused version {version} with different content")]
    CatalogEquivocation {
        /// Conflicting version number.
        version: u64,
    },
    /// The candidate decision versions are invalid or regressed.
    #[error("decision versions invalid or regressed ({detail})")]
    DecisionVersionRegression {
        /// Human-readable detail for operator logs.
        detail: String,
    },
}

fn check_monotonic_trust(
    loaded: &TokenTrust,
    candidate: &TokenTrust,
) -> Result<(), TrustReloadError> {
    if candidate.roots.trust_domain() != loaded.roots.trust_domain() {
        return Err(TrustReloadError::TrustDomainChanged {
            loaded: loaded.roots.trust_domain().as_str().to_owned(),
            candidate: candidate.roots.trust_domain().as_str().to_owned(),
        });
    }
    if candidate.roots.version() < loaded.roots.version() {
        return Err(TrustReloadError::RootsVersionRegression {
            loaded: loaded.roots.version(),
            candidate: candidate.roots.version(),
        });
    }
    if candidate.roots.version() == loaded.roots.version()
        && candidate.roots.digest() != loaded.roots.digest()
    {
        return Err(TrustReloadError::RootsEquivocation {
            version: loaded.roots.version(),
        });
    }
    if candidate.catalog.version() < loaded.catalog.version() {
        return Err(TrustReloadError::CatalogVersionRegression {
            loaded: loaded.catalog.version(),
            candidate: candidate.catalog.version(),
        });
    }
    if candidate.catalog.version() == loaded.catalog.version()
        && candidate.catalog != loaded.catalog
    {
        return Err(TrustReloadError::CatalogEquivocation {
            version: loaded.catalog.version(),
        });
    }
    if !candidate.versions.is_valid() {
        return Err(TrustReloadError::DecisionVersionRegression {
            detail: "invalid decision versions".to_owned(),
        });
    }
    if candidate.versions.registry_version < loaded.versions.registry_version {
        return Err(TrustReloadError::DecisionVersionRegression {
            detail: format!(
                "registry_version regressed from {} to {}",
                loaded.versions.registry_version, candidate.versions.registry_version
            ),
        });
    }
    for (ns, &prev_ver) in &loaded.versions.policy_bundle_versions {
        match candidate.versions.policy_bundle_versions.get(ns) {
            Some(&next_ver) if next_ver >= prev_ver => {}
            Some(&next_ver) => {
                return Err(TrustReloadError::DecisionVersionRegression {
                    detail: format!(
                        "policy bundle {ns} version regressed from {prev_ver} to {next_ver}"
                    ),
                });
            }
            None => {
                return Err(TrustReloadError::DecisionVersionRegression {
                    detail: format!(
                        "policy bundle {ns} (version {prev_ver}) cannot be dropped on reload"
                    ),
                });
            }
        }
    }
    Ok(())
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
    delegation_check: Option<delegation::Check>,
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
            delegation_check: None,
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

    /// Monotonically replaces the trust material, refusing any trust-domain
    /// mismatch or rollback of trust roots, entry catalog, or decision versions.
    ///
    /// # Errors
    /// [`TrustReloadError`] when `trust` regresses below the loaded generation.
    pub fn try_replace_trust(&self, trust: TokenTrust) -> Result<(), TrustReloadError> {
        let mut current = self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        check_monotonic_trust(&current.trust, &trust)?;
        *current = Arc::new(Loaded::new(&self.resource, trust));
        Ok(())
    }

    /// Installs the new catalog, roots and decision versions immediately when
    /// the Token Service supplies the signing keys. Only previously loaded
    /// certificates that still verify under the new roots survive. The key
    /// list supplied in `trust` is ignored. If none survive, all credentials
    /// are refused until a verified refresh succeeds.
    ///
    /// Returns the number of retained keys. Revalidation and replacement
    /// share the refresh lock so an older catalog cannot be reinstalled by
    /// a concurrent key update. The replay cache is independent of both.
    #[must_use]
    pub fn replace_trust_retaining_verified_keys(
        &self,
        mut trust: TokenTrust,
        service: &SpiffeId,
        now: UnixMillis,
    ) -> usize {
        let mut current = self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        trust.working_certificates = tatarus_token_api::verified_working_certificates(
            current.trust.working_certificates.clone(),
            &trust.roots,
            service,
            now,
        )
        .unwrap_or_default();
        let retained = trust.working_certificates.len();
        *current = Arc::new(Loaded::new(&self.resource, trust));
        retained
    }

    /// Monotonically installs the new catalog, roots, and decision versions
    /// while retaining working certificates that still verify under the new
    /// roots, refusing any trust-domain change or version rollback.
    ///
    /// # Errors
    /// [`TrustReloadError`] when `trust` regresses below the loaded generation.
    pub fn try_replace_trust_retaining_verified_keys(
        &self,
        mut trust: TokenTrust,
        service: &SpiffeId,
        now: UnixMillis,
    ) -> Result<usize, TrustReloadError> {
        let mut current = self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        check_monotonic_trust(&current.trust, &trust)?;
        trust.working_certificates = tatarus_token_api::verified_working_certificates(
            current.trust.working_certificates.clone(),
            &trust.roots,
            service,
            now,
        )
        .unwrap_or_default();
        let retained = trust.working_certificates.len();
        *current = Arc::new(Loaded::new(&self.resource, trust));
        Ok(retained)
    }

    /// Verifies a refreshed key list against the current roots and replaces only
    /// those keys. Catalog, decision versions, gateway allowlist and the spent
    /// credential cache are retained even during a concurrent trust reload.
    ///
    /// # Errors
    /// Refuses a set without a current certificate for `service`.
    pub fn refresh_working_certificates(
        &self,
        certificates: Vec<Envelope>,
        service: &SpiffeId,
        now: UnixMillis,
    ) -> Result<(), tatarus_token_api::WorkingKeysError> {
        let mut current = self
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let certificates = tatarus_token_api::verified_working_certificates(
            certificates,
            &current.trust.roots,
            service,
            now,
        )?;
        let mut trust = current.trust.clone();
        trust.working_certificates = certificates;
        *current = Arc::new(Loaded::new(&self.resource, trust));
        Ok(())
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
    /// presented by `peer`, must cover `tool` and commit to the exact `body`.
    ///
    /// # Errors
    /// [`AuthFailure`], with the reason the caller is told.
    pub fn authorize(
        &self,
        headers: &HeaderMap,
        peer: &PeerIdentity,
        tool: Tool,
        body: &[u8],
        now: UnixMillis,
    ) -> Result<Authorized, AuthFailure> {
        let pending = self.verify(headers, peer, tool, body, now)?;
        self.spend(pending, now)
    }

    pub(crate) fn verify(
        &self,
        headers: &HeaderMap,
        peer: &PeerIdentity,
        tool: Tool,
        body: &[u8],
        now: UnixMillis,
    ) -> Result<PendingAuth, AuthFailure> {
        let scope = tool.scope().map_err(|_| AuthFailure::InvalidToken)?;
        let token = bearer(headers).ok_or(AuthFailure::Unauthenticated)?;
        let loaded = self
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // Only a forwarding gateway presents credentials here (see the module
        // documentation). The agent a credential was minted for is refused on
        // its own certificate even when the token itself would verify.
        if !loaded.trust.forwarding_gateways.contains(peer.spiffe_id())
            || !loaded.trust.catalog.is_forwarding_gateway(peer.spiffe_id())
        {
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
                Some(&scope),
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
        if UnixMillis::from_secs(claims.exp) <= now {
            return Err(AuthFailure::InvalidToken);
        }
        let body = sha256(body);
        let authorized = loaded.trust.check_operation(claims, tool, &scope, body)?;
        let is_write = authorized.write.is_some();
        let until = UnixMillis::from_secs(claims.exp.saturating_add(REPLAY_GRACE_SECS));
        let observation = self
            .delegation_check
            .as_ref()
            .filter(|_| tool == Tool::GetRecord)
            .and_then(|check| check.observe(&loaded, token, claims, peer, now));
        Ok(PendingAuth {
            authorized,
            is_write,
            jti: claims.jti.clone(),
            body,
            until,
            observation,
        })
    }

    pub(crate) fn spend(
        &self,
        pending: PendingAuth,
        now: UnixMillis,
    ) -> Result<Authorized, AuthFailure> {
        self.spend_if(pending, now, || Ok(()))
    }

    pub(crate) fn spend_if<E: From<AuthFailure>>(
        &self,
        mut pending: PendingAuth,
        now: UnixMillis,
        before_first: impl FnOnce() -> Result<(), E>,
    ) -> Result<Authorized, E> {
        let spend = self
            .replay
            .lock()
            .map_err(|_| AuthFailure::Overloaded)?
            .spend_if(
                &pending.jti,
                pending.body,
                pending.until,
                now,
                self.replay_capacity,
                before_first,
            )?;
        if spend == Spend::Repeat {
            if !pending.is_write {
                return Err(AuthFailure::InvalidToken.into());
            }
            pending.authorized.resolve_only = true;
        }
        if let (Some(check), Some(observation)) = (&self.delegation_check, pending.observation) {
            check.publish(&observation);
        }
        Ok(pending.authorized)
    }

    pub(crate) fn unspend_if(&self, authorized: &Authorized, after_unspend: impl FnOnce()) {
        if authorized.resolve_only {
            return;
        }
        if let Ok(mut cache) = self.replay.lock()
            && cache.unspend(
                &authorized.jti,
                authorized.request_digest,
                authorized.replay_until,
            )
        {
            after_unspend();
        }
    }
}

pub(crate) struct PendingAuth {
    pub(crate) authorized: Authorized,
    is_write: bool,
    jti: Jti,
    body: Sha256Digest,
    until: UnixMillis,
    observation: Option<String>,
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
    fn the_connector_loads_exact_versions_including_the_platform_floor() {
        let parse = |bytes: &[u8]| {
            tatarus_canon::parse_as::<DecisionVersions>(bytes, &tatarus_canon::Limits::DEFAULT)
        };
        let valid =
            parse(br#"{"registry_version":3,"policy_bundle_versions":{"platform":4,"finance":1}}"#)
                .unwrap();
        assert!(valid.is_valid());
        assert_eq!(valid.registry_version, 3);
        let absent =
            parse(br#"{"registry_version":3,"policy_bundle_versions":{"finance":1}}"#).unwrap();
        assert!(!absent.is_valid());
        assert!(
            parse(
                br#"{"registry_version":3,"policy_bundle_versions":{"platform":4,"platform":5}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_refused_envelope_leaves_the_credential_unspent_for_one_valid_retry() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let until = now.plus(std::time::Duration::from_secs(60));
        let spend = |cache: &mut ReplayCache, guard: fn() -> Result<(), AuthFailure>| {
            cache.spend_if(&jti(1), digest(b"write"), until, now, 1, guard)
        };
        assert_eq!(
            spend(&mut cache, || Err(AuthFailure::Overloaded)),
            Err(AuthFailure::Overloaded)
        );
        assert!(cache.seen.is_empty() && cache.expiry.is_empty());
        assert_eq!(spend(&mut cache, || Ok(())), Ok(Spend::First));
        assert_eq!(
            spend(&mut cache, || panic!("repeat must only resolve")),
            Ok(Spend::Repeat)
        );
        assert_eq!(cache.seen.len(), 1);
        assert_eq!(cache.expiry.len(), 1);
    }

    #[test]
    fn a_credential_is_spent_once_per_body() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let until = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(
            cache.spend(&jti(1), digest(b"a"), until, now, 10),
            Ok(Spend::First)
        );
        // The retry can only resolve a previous commit.
        assert_eq!(
            cache.spend(&jti(1), digest(b"a"), until, now, 10),
            Ok(Spend::Repeat)
        );
        // The same credential on another body is refused.
        assert_eq!(
            cache.spend(&jti(1), digest(b"b"), until, now, 10),
            Err(AuthFailure::InvalidToken)
        );
        // After the entry is forgotten the credential has expired anyway,
        // and the resource server refuses it before the cache is asked.
        let later = until.plus(std::time::Duration::from_secs(1));
        assert_eq!(
            cache.spend(&jti(1), digest(b"b"), until, later, 10),
            Ok(Spend::First)
        );
    }

    #[test]
    fn a_full_cache_fails_closed_until_entries_expire() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let until = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(
            cache.spend(&jti(1), digest(b"a"), until, now, 2),
            Ok(Spend::First)
        );
        assert_eq!(
            cache.spend(&jti(2), digest(b"a"), until, now, 2),
            Ok(Spend::First)
        );
        assert_eq!(
            cache.spend(&jti(3), digest(b"a"), until, now, 2),
            Err(AuthFailure::Overloaded)
        );
        let later = until.plus(std::time::Duration::from_secs(1));
        assert_eq!(
            cache.spend(&jti(3), digest(b"a"), until, later, 2),
            Ok(Spend::First)
        );
    }

    #[test]
    fn expiry_removes_exactly_the_entries_that_are_due() {
        let mut cache = ReplayCache::default();
        let now = UnixMillis(1_800_000_000_000);
        let soon = now.plus(std::time::Duration::from_secs(30));
        let late = now.plus(std::time::Duration::from_secs(120));
        assert_eq!(
            cache.spend(&jti(1), digest(b"a"), soon, now, 10),
            Ok(Spend::First)
        );
        assert_eq!(
            cache.spend(&jti(2), digest(b"a"), late, now, 10),
            Ok(Spend::First)
        );
        assert_eq!(
            cache.spend(&jti(3), digest(b"a"), soon, now, 10),
            Ok(Spend::First)
        );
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
