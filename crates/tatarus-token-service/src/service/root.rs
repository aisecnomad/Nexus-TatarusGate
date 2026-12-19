//! Edge requests, tree ceilings and the first token of a delegation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::limits::delegation::{
    HOPS_CEILING, HOPS_DEFAULT, TOKEN_MAX_TTL, TREE_DEFAULT_TTL, TREE_MAX_TTL,
};
use tatarus_core::{
    BackendName, Jti, Namespace, OperationId, PodUid, ResourceUri, ScopeName, Sha256Digest,
    SpiffeId, Subject, ToolName, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::KeyManager;
use tatarus_crypto::random::random_array;
use tatarus_idp_session::Ceiling;
use tatarus_token::{
    ActorChain, Confirmation, DelegationClaims, ExchangeError, Lineage, MAX_TARGETS,
    MintError as CoreMintError, Scope, TreeError, TreeRecord, TreeSpec, sign as core_sign,
};
use tatarus_trust::TrustRoots;
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};

use super::{
    EdgeSession, IssuedTokenMeta, MIN_TOKEN_LIFETIME, MintError, MintedToken, PodBindingState,
    RevocationQuery, RevocationSet, Takeback, TokenService, TxnRecord, check_advisory_label,
    check_tool_binding, scope_from_set,
};
use crate::approvals::ApprovalRefusal;
use crate::entry_file::MinimalAgentEntry;

/// Request from an edge initiator to start a new delegation tree and mint its first token (`RMP-031`).
#[derive(Debug, Clone)]
pub struct RootMintRequest {
    /// Verified mTLS SPIFFE ID of the edge initiator submitting the request.
    pub edge_caller: SpiffeId,
    /// The pod instance the edge initiator's certificate names, when it names one. A
    /// revoked pod opens no tree (`REV-017`), whatever its workload is allowed.
    pub edge_pod: Option<PodUid>,
    /// OAuth `client_id` (`RMP-020`, parsed into a canonical [`BackendName`]).
    pub client_id: String,
    /// Originating `sub` (opaque `usr_...` handle from [`TokenService::derive_user_handle`] or scheduled `SpiffeId`).
    pub sub: Subject,
    /// Originating IdP session start timestamp (required for interactive user flows under `V23`).
    pub session_started_at: Option<UnixMillis>,
    /// When the session the edge verified ends: the earliest of the edge access token's expiry,
    /// the federation ceiling and the identity provider's session end. Required for a user's
    /// tree, which never outlives it (`RMP-033`); a scheduled service's tree may leave it out.
    pub session_ends_at: Option<UnixMillis>,
    /// First agent workload receiving the root delegation.
    pub entry_agent: BackendName,
    /// Verified pod UID of the first agent instance (`RMP-029`).
    pub agent_pod_uid: PodUid,
    /// Sender-constrained confirmation thumbprint for the first agent (`RMP-029`).
    pub agent_cnf: Confirmation,
    /// Target backend or A2A agent for the initial token.
    pub target_backend: BackendName,
    /// Optional target tool (checked against tool-level revocations and preserved across renewals).
    pub target_tool: Option<ToolName>,
    /// Requested scopes for `target_backend`.
    pub requested_scopes: BTreeSet<ScopeName>,
    /// Requested hop budget (`None` -> `HOPS_DEFAULT`, checked against `HOPS_CEILING` and agent `max_hops`).
    pub requested_hops: Option<u8>,
    /// Requested tree lifetime (`None` -> `TREE_DEFAULT_TTL`, `<= TREE_MAX_TTL`).
    pub requested_tree_ttl: Option<Duration>,
    /// Enable High-Assurance Mode on this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label (`REV-022`).
    pub advisory_label: Option<String>,
    /// Leave `None`. A root mint that names the operation of a high-impact call is refused
    /// with [`CoreMintError::NoIntent`]: a dispatch intent names its tree, and this mint is
    /// what opens the tree, so no intent can be on record for the call. The token of a
    /// high-impact call comes from [`TokenService::exchange`], which is held to the call's
    /// intent.
    pub operation_binding: Option<(OperationId, Sha256Digest)>,
    /// The identity-provider session the edge verified for a user's tree (`RMP-033`,
    /// ADR 0024). The service keeps the session, bounds the tree's tokens by its
    /// [`Ceiling`], polls its provider while it has a live tree
    /// ([`TokenService::check_due_sessions`]) and ends its trees when the provider ends
    /// it. `None` for a scheduled service's tree, and, until
    /// [`TokenService::require_edge_sessions`] is set, for a user's tree whose edge
    /// records no session: the tree is then bounded by `session_ends_at` alone.
    pub session: Option<EdgeSession>,
}

impl TokenService {
    /// Derives an opaque, pseudonymous [`UserHandle`] (`usr_<16hex>`) via [`KeyManager::derive`]
    /// under [`tatarus_crypto::DerivationMaster::SubjectMap`] (`RMP-020`).
    ///
    /// # Errors
    /// Returns [`MintError::KeyManagement`] if `key_manager` refuses or fails derivation.
    pub fn derive_user_handle(
        &self,
        key_manager: &dyn KeyManager,
        tenant: &Namespace,
        idp_issuer: &str,
        idp_subject: &str,
    ) -> Result<UserHandle, MintError> {
        if idp_issuer.is_empty() || idp_subject.is_empty() {
            return Err(MintError::InvalidParameter(
                "idp_issuer and idp_subject must be non-empty",
            ));
        }
        tatarus_crypto::keymanager::derive_user_handle(
            key_manager,
            &self.service_spiffe,
            tenant,
            idp_issuer,
            idp_subject,
        )
        .map_err(|error| MintError::KeyManagement(error.to_string()))
    }

    /// The targets a tree entered at `entry` may reach, with the most scope at each.
    ///
    /// A tree is opened with what its entry agent's grants lead to, not with every entry of the
    /// catalog: the agent's own targets, and those of every agent it can reach through them.
    /// A tree's ceiling is then no wider than its lineage can use, and a catalog larger than
    /// [`MAX_TARGETS`] does not stop every root mint. The hop budget is not applied here: the
    /// exchange rules spend it, and refuse with their own reason when it runs out.
    fn tree_ceilings(
        &self,
        entry: &MinimalAgentEntry,
    ) -> Result<BTreeMap<ResourceUri, Scope>, MintError> {
        let mut granted: BTreeMap<ResourceUri, BTreeSet<ScopeName>> = BTreeMap::new();
        let mut visited: BTreeSet<&BackendName> = BTreeSet::from([&entry.name]);
        let mut callers = vec![entry];
        while let Some(caller) = callers.pop() {
            for (target, scopes) in &caller.allowed_targets {
                let Some((_, _, uri, _)) = self.catalog.resolve_target(target) else {
                    continue;
                };
                // A grant of no scope reaches nothing: every request names at least one.
                if scopes.is_empty() {
                    continue;
                }
                granted
                    .entry(uri)
                    .or_default()
                    .extend(scopes.iter().cloned());
                if let Some(callee) = self.catalog.agent_by_name(target)
                    && visited.insert(&callee.name)
                {
                    callers.push(callee);
                }
            }
        }
        granted
            .into_iter()
            .map(|(uri, names)| Ok((uri, scope_from_set(&names)?)))
            .collect()
    }

    /// Mints the root token of a new delegation tree (`RMP-029`, `RMP-031`, `RMP-033`, `RMP-045`).
    ///
    /// Opens a [`tatarus_token::TreeRecord`] and stores its [`Lineage`] in the transactional store
    /// so every subsequent [`TokenService::exchange`] executes directly through [`tatarus_token::mint`].
    ///
    /// The root is signed with the working key only after its certificate verifies against
    /// `roots`, as every exchange and renewal is. Nothing is stored and no pod is bound unless
    /// the token was signed, so a refused mint leaves the service as it found it, less the
    /// trees that had ended ([`drop_ended_trees`](Self::drop_ended_trees)).
    ///
    /// # Errors
    /// Returns [`MintError`] on unauthorized or revoked edge caller, unregistered agent/backend,
    /// ungranted scopes, invalid `client_id`/TTL/hops, a missing or ended session, a working
    /// certificate the roots do not vouch for, active revocation, or state-isolation conflict.
    /// A request that names an operation is refused with [`CoreMintError::NoIntent`]: see
    /// [`RootMintRequest::operation_binding`]. A catalog with federation bindings
    /// only opens trees through [`TokenService::mint_root_federated`].
    pub fn mint_root(
        &mut self,
        req: RootMintRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if self.signed_routes.is_some() {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
        }
        if matches!(req.sub, Subject::User(_)) && req.session_started_at.is_none() {
            return Err(MintError::InvalidParameter(
                "user delegation trees must record session_started_at",
            ));
        }
        self.open_root(req, roots, revocations, now)
    }

    pub(super) fn open_root(
        &mut self,
        req: RootMintRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        if !self.catalog.is_edge_initiator(&req.edge_caller) {
            return Err(MintError::UnauthorizedEdgeInitiator(req.edge_caller));
        }
        // Every tree that is opened makes room first, so the store holds the live trees and not
        // every tree there has been. An ended tree mints nothing, so this refuses nobody.
        self.expire_trees(now);
        // A root mint names the edge instance that opened the tree. A certificate
        // that names no pod cannot be reached by a pod-instance kill (`REV-017`,
        // TS6), so the mint is refused rather than opened unnamed.
        let Some(edge_pod) = req.edge_pod.as_ref() else {
            return Err(MintError::InvalidParameter(
                "edge certificate must identify its pod",
            ));
        };
        // A revoked edge workload, one in a revoked tenant, or a revoked instance of the edge
        // starts no tree (`REV-016`, `REV-017`, `REV-020`).
        revocations.check_edge(&req.edge_caller, Some(edge_pod))?;
        // A token for one operation is a terminal dispatch credential, minted only
        // against that call's dispatch intent. An intent names its tree, and this tree has no
        // name until it is opened below, so none can be on record. The exchange checks one.
        if req.operation_binding.is_some() {
            return Err(MintError::CoreMint(CoreMintError::NoIntent));
        }
        let client_id = BackendName::parse(&req.client_id)
            .map_err(|_| MintError::InvalidParameter("invalid client_id"))?;
        check_advisory_label(req.advisory_label.as_deref())?;
        if req.requested_scopes.is_empty() {
            return Err(MintError::InvalidParameter(
                "requested_scopes must be non-empty",
            ));
        }
        let scope = scope_from_set(&req.requested_scopes)?;

        if let Some(started) = req.session_started_at
            && started > now
        {
            return Err(MintError::InvalidParameter(
                "session_started_at cannot be in the future",
            ));
        }

        // A user's tree ends with the session the edge verified, never eight hours after the
        // mint whatever the session's length (`RMP-033`).
        let session_ends_at = match (&req.sub, req.session_ends_at) {
            (Subject::User(_), None) => {
                return Err(MintError::InvalidParameter(
                    "user delegation trees must record session_ends_at",
                ));
            }
            (_, Some(end)) if end <= now => return Err(MintError::TreeExpiredOrExhausted),
            (_, end) => end,
        };

        let tree_ttl = req.requested_tree_ttl.unwrap_or(TREE_DEFAULT_TTL);
        if tree_ttl.is_zero() || tree_ttl > TREE_MAX_TTL {
            return Err(MintError::InvalidParameter(
                "tree TTL must be in (0, 8 hours]",
            ));
        }

        let agent = self
            .catalog
            .agent_by_name(&req.entry_agent)
            .ok_or_else(|| MintError::UnregisteredEntry(req.entry_agent.as_str().to_owned()))?
            .clone();

        // The session the edge verified bounds the tree too: no token, and no txn record,
        // outlives the session's ceiling (ADR 0024). `session_ends_at` is the earliest end the
        // edge knows, so it stands for the edge token's expiry under the expiry rule.
        let planned_session = match req.session_ends_at {
            Some(edge_token_expires) => {
                self.plan_edge_session(&req, &agent.namespace, edge_token_expires, now)?
            }
            None => self.plan_edge_session(&req, &agent.namespace, now, now)?,
        };
        let session_ends_at = match &planned_session {
            Some((_, Ceiling::Until { at, .. })) => {
                Some(session_ends_at.map_or(*at, |end| end.min(*at)))
            }
            Some((_, Ceiling::Unbounded)) | None => session_ends_at,
        };

        let (target_ns, target_spiffe, target_uri, target_is_agentic) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;

        let allowed_for_target =
            agent
                .allowed_targets
                .get(&req.target_backend)
                .ok_or_else(|| MintError::UnauthorizedScopes {
                    agent: agent.name.clone(),
                    target: req.target_backend.clone(),
                })?;
        if !req
            .requested_scopes
            .iter()
            .all(|s| allowed_for_target.contains(s))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: agent.name,
                target: req.target_backend,
            });
        }

        // A root carries no approval and bypasses the exchange rules. Apply rule 11 here too:
        // neither a destructive scope nor a target whose taint cannot be read may gain
        // authority through this entry point when the same exchange would require approval.
        if self.required_payments.contains_key(&req.target_backend) {
            return Err(ApprovalRefusal::PaymentRequired.into());
        }
        let backend_entry = self.catalog.backend_by_name(&req.target_backend);
        if let Some(backend) = backend_entry
            && (backend.external_sink
                || req
                    .requested_scopes
                    .iter()
                    .any(|scope| backend.destructive_scopes.contains(scope)))
        {
            return Err(MintError::CoreMint(CoreMintError::Refused(
                ExchangeError::ApprovalRequired,
            )));
        }

        check_tool_binding(backend_entry, req.target_tool.as_ref(), None)?;

        let agent_max_hops = agent.max_hops.unwrap_or(HOPS_DEFAULT);
        if agent_max_hops > HOPS_CEILING {
            return Err(MintError::HopBudgetExhausted);
        }
        let initial_hops = req
            .requested_hops
            .unwrap_or(HOPS_DEFAULT.min(agent_max_hops));
        if initial_hops > HOPS_CEILING || initial_hops > agent_max_hops {
            return Err(MintError::HopBudgetExhausted);
        }

        let is_self_entry = req.target_backend == req.entry_agent;
        let token_hops_left = if is_self_entry {
            initial_hops
        } else if target_is_agentic {
            initial_hops
                .checked_sub(1)
                .ok_or(MintError::HopBudgetExhausted)?
        } else {
            initial_hops
        };

        let txn = Txn::from_random(random_array::<16>()?);
        let jti = Jti::from_random(random_array::<16>()?);
        revocations.check(&RevocationQuery {
            txn: &txn,
            sub: &req.sub,
            session_started_at: req.session_started_at,
            actor_spiffe: &agent.spiffe_id,
            actor_ns: &agent.namespace,
            actor_pod: &req.agent_pod_uid,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: req.target_tool.as_ref(),
            advisory_label: req.advisory_label.as_deref(),
        })?;

        // Checked here and recorded only once the token is signed.
        let isolation = agent.effective_isolation();
        let pod_binding = self.pod_binding(
            &agent.spiffe_id,
            &req.agent_pod_uid,
            isolation,
            &txn,
            &req.sub,
        )?;

        let mut targets = self.tree_ceilings(&agent)?;
        targets
            .entry(target_uri.clone())
            .or_insert_with(|| scope.clone());
        if targets.len() > MAX_TARGETS {
            return Err(MintError::TooManyReachableTargets(agent.name));
        }
        let tree = TreeRecord::open(
            TreeSpec {
                txn: txn.clone(),
                sub: req.sub.clone(),
                session_ends_at,
                lifetime: Some(tree_ttl),
                targets,
                hop_budget: Some(initial_hops),
                call_budget: None,
            },
            now,
        )
        .map_err(map_tree_error)?;

        let iat = now.as_secs();
        let exp = now.plus(TOKEN_MAX_TTL).min(tree.ends_at()).as_secs();
        if UnixMillis::from_secs(exp).since(now) < MIN_TOKEN_LIFETIME {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let act = if is_self_entry {
            None
        } else {
            Some(ActorChain::new(agent.spiffe_id.clone()))
        };

        let claims = DelegationClaims {
            operation: None,
            iss: self.issuer_uri.clone(),
            sub: req.sub.clone(),
            client_id: client_id.clone(),
            aud: target_uri.clone(),
            iat,
            exp,
            jti: jti.clone(),
            txn: txn.clone(),
            scope: scope.clone(),
            hops_left: token_hops_left,
            pod_uid: req.agent_pod_uid,
            cnf: req.agent_cnf,
            act,
            approval: None,
        };

        let key = self.active_working_key(roots, now)?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scopes_wal = Scopes::new(req.requested_scopes)
            .map_err(|_| MintError::InvalidParameter("too many scopes"))?;

        let record = TxnRecord {
            txn: txn.clone(),
            sub: req.sub.clone(),
            client_id,
            session_started_at: req.session_started_at,
            state_isolation: isolation,
            high_assurance: req.high_assurance,
            advisory_label: req.advisory_label,
            started_at: now,
            expires_at: tree.ends_at(),
            last_actor_pop_at: now,
            initial_hops,
            calls_minted: 1,
        };
        let lineage = Lineage::new(jti.clone(), [(target_uri.clone(), scope)])
            .map_err(|_| MintError::InvalidParameter("invalid initial lineage"))?;
        let meta = IssuedTokenMeta {
            actor_spiffe: agent.spiffe_id.clone(),
            target_backend: req.target_backend,
            target_tool: req.target_tool,
            forwarder: None,
            operation_binding: None,
            window_anchor: now,
            renewed: false,
        };

        let mint_record = MintRecord {
            operation_id: None,
            jti: jti.clone(),
            txn: txn.clone(),
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Exchange,
            sub: req.sub,
            actor: agent.spiffe_id,
            audience: target_uri,
            scope: scopes_wal,
            hops_left: token_hops_left,
            approval_h: None,
            request_digest: None,
        };

        if let Some((mut session, _)) = planned_session {
            let policy = self
                .session_policies
                .get(&session.identity().issuer)
                .ok_or_else(|| {
                    MintError::UnknownSessionIssuer(session.identity().issuer.clone())
                })?;
            session.start_tree(txn.clone(), now, policy)?;
            self.tree_sessions
                .insert(txn.clone(), session.identity().key.clone());
            // BTreeMap::insert retains the original key when updating an existing
            // session. Only a new session after removal gets a new allocation.
            self.sessions
                .insert(Arc::new(session.identity().key.clone()), session);
        }
        // A pod bound to this tree and no other can be set free again if the token is
        // withdrawn: no other mint can have found the binding already there, because it would
        // have been refused, and the token never left. A pod bound to a user is not: another
        // mint for that user may since have found the binding there, been admitted by it, and
        // handed out a token.
        let mut bound_to_this_tree = None;
        if let Some((pod, state)) = pod_binding {
            if matches!(state, PodBindingState::PerTxn(_)) {
                bound_to_this_tree = Some(pod.clone());
            }
            self.bind_pod(pod, state);
        }
        self.store.open_tree(tree, record, jti, lineage, meta);

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
            charge: None,
            takeback: Takeback::Root {
                pod: bound_to_this_tree,
            },
            approval_use: None,
        })
    }
}

fn map_tree_error(err: TreeError) -> MintError {
    match err {
        TreeError::HopBudgetTooHigh => MintError::HopBudgetExhausted,
        TreeError::LifetimeOutOfRange
        | TreeError::CallBudgetOutOfRange
        | TreeError::SessionEnded => MintError::TreeExpiredOrExhausted,
        TreeError::NoTargets
        | TreeError::TooManyTargets
        | TreeError::SessionRequired
        | TreeError::WouldWiden => {
            MintError::InvalidParameter("invalid delegation tree specification")
        }
    }
}
