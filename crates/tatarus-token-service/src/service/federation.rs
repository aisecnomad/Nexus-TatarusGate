//! Verification and redemption of federated root requests.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Namespace, PodUid, ScopeName, Sha256Digest, SpiffeId, Subject, ToolName,
    UnixMillis,
};
use tatarus_crypto::KeyManager;
use tatarus_federation::{AuthFlow, FederatedIdentity, FederationRouter, ProviderKind};
use tatarus_idp_events::IssuerName;
use tatarus_idp_session::{Expectation, SessionKey};
use tatarus_token::Confirmation;
use tatarus_trust::TrustRoots;

use super::{
    EdgeSession, MintError, MintedToken, RevocationSet, RootMintRequest, TokenService,
    check_advisory_label, check_tool_binding,
};
use crate::approvals::ApprovalRefusal;

/// A root mint from a federated credential (`RMP-032`, `RMP-034`): the edge presents the
/// credential a person or workload got from a configured identity provider or cloud STS, the
/// service verifies it through its [`FederationRouter`] and opens the tree for the subject it
/// names, under the session it names.
#[derive(Clone)]
pub struct FederatedRootMintRequest {
    /// Verified mTLS SPIFFE ID of the edge initiator submitting the request.
    pub edge_caller: SpiffeId,
    /// The pod instance the edge initiator's certificate names, when it names one. A
    /// revoked pod opens no tree (`REV-017`), whatever its workload is allowed.
    pub edge_pod: Option<PodUid>,
    /// OAuth `client_id` of the edge application (`RMP-020`).
    pub client_id: String,
    /// The provider the credential is from, as the edge says. The adapter configured for the
    /// provider and `tenant` verifies it; a credential from another provider fails there.
    pub provider: ProviderKind,
    /// Whether the credential is a person's (three-legged) or a workload's (two-legged).
    pub flow: AuthFlow,
    /// The tenant the tree runs in: the entry agent's namespace, and the namespace the
    /// provider's adapter is configured for.
    pub tenant: Namespace,
    /// The federated credential, compact. Verified, never stored: receipts carry
    /// [`FederatedIdentity::credential_digest`].
    pub credential: String,
    /// When the person's session at the provider started, if the edge knows (`auth_time`).
    /// The tree records the earlier of this and the credential's issue time.
    pub session_started_at: Option<UnixMillis>,
    /// The configured name of the provider's session policy
    /// ([`TokenService::set_session_policy`]), when the service is to keep the person's
    /// session and poll the provider for it (ADR 0024). `None` opens the tree bounded by the
    /// credential's expiry alone, which [`TokenService::require_edge_sessions`] refuses.
    pub session_issuer: Option<IssuerName>,
    /// First agent workload receiving the root delegation.
    pub entry_agent: BackendName,
    /// Verified pod UID of the first agent instance (`RMP-029`).
    pub agent_pod_uid: PodUid,
    /// Sender-constrained confirmation thumbprint for the first agent (`RMP-029`).
    pub agent_cnf: Confirmation,
    /// Target backend or A2A agent for the initial token.
    pub target_backend: BackendName,
    /// Optional target tool.
    pub target_tool: Option<ToolName>,
    /// Requested scopes for `target_backend`, held to the entry agent's grants in the entry
    /// file as every root's are. Signed OIDC routes also require each scope in the
    /// verified provider identity. No signed workload route means no workload mint.
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Requested hop budget.
    pub requested_hops: Option<u8>,
    /// Requested tree lifetime.
    pub requested_tree_ttl: Option<Duration>,
    /// Enable High-Assurance Mode on this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label (`REV-022`).
    pub advisory_label: Option<String>,
}

impl std::fmt::Debug for FederatedRootMintRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederatedRootMintRequest")
            .field("edge_caller", &self.edge_caller)
            .field("edge_pod", &self.edge_pod)
            .field("client_id", &self.client_id)
            .field("provider", &self.provider)
            .field("flow", &self.flow)
            .field("tenant", &self.tenant)
            .field("credential_len", &self.credential.len())
            .field("session_started_at", &self.session_started_at)
            .field("session_issuer", &self.session_issuer)
            .field("entry_agent", &self.entry_agent)
            .field("agent_pod_uid", &self.agent_pod_uid)
            .field("target_backend", &self.target_backend)
            .field("target_tool", &self.target_tool)
            .field("requested_scopes", &self.requested_scopes)
            .field("requested_hops", &self.requested_hops)
            .field("requested_tree_ttl", &self.requested_tree_ttl)
            .field("high_assurance", &self.high_assurance)
            .field("advisory_label", &self.advisory_label)
            .finish()
    }
}

/// What a federated root mint produced.
#[derive(Debug, Clone)]
pub struct FederatedMint {
    /// The root token and its mint record.
    pub token: MintedToken,
    /// The verified identity the tree was opened for, for the receipt: the provider, the
    /// pinned key that verified the credential and the credential's digest, never the
    /// credential.
    pub identity: FederatedIdentity,
}

/// A verified, single-use request waiting for replay admission. No token has
/// been signed. Only the issuing service with the same catalog may finish it.
/// It carries no compact provider credential and cannot be cloned or decoded.
pub struct PendingFederatedRoot {
    service: Arc<()>,
    catalog: Sha256Digest,
    checked_at: UnixMillis,
    root: RootMintRequest,
    identity: FederatedIdentity,
}

impl PendingFederatedRoot {
    /// Use the provider expiry, even when the tree has a shorter life.
    #[must_use]
    pub const fn replay_slot(&self) -> (Sha256Digest, UnixMillis) {
        (self.identity.replay_key, self.identity.expires_at)
    }
}

impl TokenService {
    /// Whether this process has authenticated issuer routes which need
    /// provider replay admission in addition to forwarded proof admission.
    #[must_use]
    pub const fn has_federation_routes(&self) -> bool {
        self.signed_routes.is_some()
    }

    /// Gives the service the adapters that verify federated credentials
    /// ([`TokenService::mint_root_federated`]). Returns the router replaced, if any.
    /// This fallback is never consulted for a catalog with signed federation routes.
    pub fn set_federation_router(&mut self, router: FederationRouter) -> Option<FederationRouter> {
        self.federation_instance = Arc::new(());
        self.federation.replace(router)
    }

    /// Opens a delegation tree from a federated credential (`RMP-032`, `RMP-034`).
    ///
    /// The edge is checked first, then the tenant and the session policy the request names,
    /// so that a caller the service does not trust gets no credential verified and consumes
    /// nothing in the adapter's replay guard. The credential is then verified through the
    /// [`FederationRouter`] for `tenant` and `provider`, and the tree is opened by
    /// [`TokenService::mint_root`] for the subject it names: a person's handle derived from
    /// the provider's issuer and the credential's subject, so that the same person has the same
    /// handle whichever path verified them. A service account needs an explicit signed
    /// mapping to its registered agent SPIFFE ID. The tree ends no later than the credential expires,
    /// and when `session_issuer` is set it runs under the provider's session, keyed by the
    /// credential's `sid`, which the service polls as ADR 0024 fixes.
    ///
    /// # Errors
    /// [`MintError::FederationNotConfigured`] with no router, [`MintError::Federation`] for a
    /// credential the adapter refuses or a provider with no adapter for the tenant,
    /// [`MintError::FederatedTenantMismatch`] for an entry agent outside the tenant,
    /// [`MintError::FederatedWorkloadUnsupported`] for an unmapped two-legged credential, and the
    /// errors of [`TokenService::mint_root`].
    pub fn mint_root_federated(
        &mut self,
        req: FederatedRootMintRequest,
        key_manager: &dyn KeyManager,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<FederatedMint, MintError> {
        let pending = self.prepare_federated_root(req, key_manager, now)?;
        self.complete_federated_root(pending, roots, revocations, now)
    }

    /// Verify the edge, signed route and provider claims before spending a
    /// shared replay slot. The local adapter also spends its single use. An
    /// interrupted admission requires a fresh credential.
    ///
    /// # Errors
    /// Returns the authentication and request errors of [`Self::mint_root_federated`].
    pub fn prepare_federated_root(
        &self,
        mut req: FederatedRootMintRequest,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<PendingFederatedRoot, MintError> {
        if !self.catalog.is_edge_initiator(&req.edge_caller) {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
        }
        let (router, workload) = match &self.signed_routes {
            Some(routes) => (&routes.router, routes.bind(&mut req, now)?),
            None => (
                self.federation
                    .as_ref()
                    .ok_or(MintError::FederationNotConfigured)?,
                None,
            ),
        };
        // Before the credential is handed to a provider's adapter, which may call out.
        check_advisory_label(req.advisory_label.as_deref())?;
        let agent_namespace = self
            .catalog
            .agent_by_name(&req.entry_agent)
            .ok_or_else(|| MintError::UnregisteredEntry(req.entry_agent.as_str().to_owned()))?
            .namespace
            .clone();
        if agent_namespace != req.tenant {
            return Err(MintError::FederatedTenantMismatch {
                credential: req.tenant,
                agent: agent_namespace,
            });
        }
        if let Some(issuer) = &req.session_issuer
            && !self.session_policies.contains_key(issuer)
        {
            return Err(MintError::UnknownSessionIssuer(issuer.clone()));
        }
        let (_, _, target_uri, _) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;

        // Reject an impossible root before the adapter consumes a one-use credential.
        if self.required_payments.contains_key(&req.target_backend) {
            return Err(ApprovalRefusal::PaymentRequired.into());
        }
        check_tool_binding(
            self.catalog.backend_by_name(&req.target_backend),
            req.target_tool.as_ref(),
            None,
        )?;
        let bootstrap = router.bootstrap_exchange(
            req.provider,
            req.flow,
            &req.tenant,
            target_uri,
            &req.credential,
            now,
        )?;
        let identity = bootstrap.identity;
        if identity.tenant != req.tenant {
            return Err(MintError::FederatedTenantMismatch {
                credential: identity.tenant,
                agent: req.tenant,
            });
        }
        // The provider's verified scope and the signed agent grant both
        // constrain a federated root. Neither may widen the other.
        if self.signed_routes.is_some() && !req.requested_scopes.is_subset(&identity.scopes) {
            return Err(MintError::UnauthorizedScopes {
                agent: req.entry_agent,
                target: req.target_backend,
            });
        }
        if bootstrap.max_tree_ends_at <= now {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        let sub = match (identity.flow, workload) {
            (AuthFlow::ThreeLegged, None) => Subject::User(self.derive_user_handle(
                key_manager,
                &identity.tenant,
                &identity.issuer,
                &identity.subject,
            )?),
            (AuthFlow::TwoLegged, Some(grant)) => Subject::Service(grant.resolve(&identity)?),
            _ => return Err(MintError::FederatedWorkloadUnsupported),
        };
        let session = match (&req.session_issuer, &identity.session_id) {
            (None, _) => None,
            (Some(_), None) => {
                return Err(MintError::InvalidParameter(
                    "the federated credential names no session",
                ));
            }
            (Some(issuer), Some(sid)) => {
                let client_id =
                    identity
                        .client_id
                        .as_deref()
                        .ok_or(MintError::InvalidParameter(
                            "the federated credential names no client",
                        ))?;
                let expect = Expectation::new(&identity.issuer, &identity.subject, client_id)
                    .and_then(|expect| expect.with_sid(sid))
                    .map_err(|_| {
                        MintError::InvalidParameter(
                            "the federated credential's issuer, subject, client or sid is not an introspection member",
                        )
                    })?;
                Some(EdgeSession {
                    key: SessionKey::parse(sid).map_err(|_| {
                        MintError::InvalidParameter(
                            "the federated credential's sid is not a session key",
                        )
                    })?,
                    issuer: issuer.clone(),
                    expect,
                })
            }
        };
        if identity.flow == AuthFlow::TwoLegged && req.session_started_at.is_some() {
            return Err(tatarus_federation::FederationError::FlowMismatch.into());
        }
        let session_started_at = match identity.flow {
            AuthFlow::TwoLegged => None,
            AuthFlow::ThreeLegged => match (self.signed_routes.is_some(), identity.auth_time) {
                (_, Some(auth_time)) => {
                    let verified_start = auth_time.min(identity.issued_at).min(now);
                    Some(
                        req.session_started_at
                            .map_or(verified_start, |edge_start| edge_start.min(verified_start)),
                    )
                }
                // Under signed OIDC routes, an unverified edge assertion cannot manufacture a
                // post-cutoff sign-in timestamp when the signed token omitted `auth_time`.
                (true, None) => None,
                (false, None) => req.session_started_at.map(|edge_start| {
                    if edge_start > now {
                        edge_start
                    } else {
                        edge_start.min(identity.issued_at)
                    }
                }),
            },
        };
        Ok(PendingFederatedRoot {
            service: Arc::clone(&self.federation_instance),
            catalog: *self.catalog.digest(),
            checked_at: now,
            identity,
            root: RootMintRequest {
                edge_caller: req.edge_caller,
                edge_pod: req.edge_pod,
                client_id: req.client_id,
                sub,
                session_started_at,
                session_ends_at: Some(bootstrap.max_tree_ends_at),
                entry_agent: req.entry_agent,
                agent_pod_uid: req.agent_pod_uid,
                agent_cnf: req.agent_cnf,
                target_backend: req.target_backend,
                target_tool: req.target_tool,
                requested_scopes: req.requested_scopes,
                requested_hops: req.requested_hops,
                requested_tree_ttl: req.requested_tree_ttl,
                high_assurance: req.high_assurance,
                advisory_label: req.advisory_label,
                operation_binding: None,
                session,
            },
        })
    }

    /// After admission, authorize again against the current revocations,
    /// session state, grants and working certificate under the mint lock.
    ///
    /// # Errors
    /// Refuses an expired request, clock rollback, replacement service,
    /// changed catalog or any error of [`Self::mint_root`].
    pub fn complete_federated_root(
        &mut self,
        pending: PendingFederatedRoot,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<FederatedMint, MintError> {
        if !Arc::ptr_eq(&pending.service, &self.federation_instance)
            || pending.catalog != *self.catalog.digest()
            || now < pending.checked_at
            || now >= pending.identity.expires_at
        {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        let token = self.open_root(pending.root, roots, revocations, now)?;
        Ok(FederatedMint {
            token,
            identity: pending.identity,
        })
    }
}
