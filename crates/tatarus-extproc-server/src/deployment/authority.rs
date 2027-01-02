//! Out-of-band task authorities. An MCP request can select a previously
//! authorized task through its authenticated identity, never supply authority.

use std::collections::BTreeMap;
use std::sync::Mutex;

use tatarus_approval::{
    ApprovalError, ApprovalSubject, ExclusionContext, PreviewBinding, RetryCaller, Ticket,
    VerifiedTaskGrant,
};
use tatarus_canon::{Limits, Value, parse, to_canonical_bytes};
use tatarus_core::{BackendName, Sha256Digest};
use tatarus_core::{SpiffeId, Txn, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_policy::VerifiedApprovals;
use tatarus_registry::Registry;
use tatarus_token::DelegationClaims;

use super::{Deployment, ExchangeSource};
use crate::approval_host::HostError;

const CAPACITY: usize = 4096;
/// Maximum concurrent live task grants held for a single workload identity,
/// preventing one agent from exhausting [`CAPACITY`] for other agents.
const MAX_GRANTS_PER_ACTOR: usize = 256;
/// Maximum concurrent staged approved writes held for a single workload
/// identity, preventing one agent from exhausting [`CAPACITY`] for others.
const MAX_WRITES_PER_ACTOR: usize = 256;

type WriteKey = (Txn, SpiffeId, Sha256Digest);

/// Why a staged write left the ready set. The approval stays spent either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteSpend {
    /// The matching dispatch selected the approval.
    Selected,
    /// The key matched, but registry, subject, backend, or expiry no longer did.
    BindingMismatch,
}

#[derive(Default)]
pub(super) struct Authority {
    grants: Mutex<BTreeMap<(Txn, SpiffeId), VerifiedTaskGrant>>,
    writes: Mutex<BTreeMap<WriteKey, ApprovedWrite>>,
}

pub(super) struct ApprovedWrite {
    registry: Sha256Digest,
    subject: ApprovalSubject,
    pub(super) rules: VerifiedApprovals,
    pub(super) h: Sha256Digest,
    pub(super) preview: Sha256Digest,
    pub(super) proof: String,
}

impl ApprovedWrite {
    pub(super) const fn expires_at(&self) -> UnixMillis {
        self.subject.expires_at
    }

    pub(super) fn matches_policy(&self, version: Sha256Digest) -> bool {
        self.subject.policy_version == version.to_prefixed()
    }
}

impl Authority {
    /// Select evidence at most once. Reinstalling evidence cannot spend the
    /// approval twice as only the Token Service holds the redeemable ticket.
    /// A later deny does not put the approval back.
    pub(super) fn take_write(
        &self,
        claims: &DelegationClaims,
        actor: &SpiffeId,
        backend: &BackendName,
        body: &[u8],
        registry: &Registry,
        now: UnixMillis,
    ) -> Option<ApprovedWrite> {
        let key = (claims.txn.clone(), actor.clone(), sha256(body));
        let approval = self.writes.lock().ok()?.remove(&key)?;
        let matched = approval.registry == *registry.digest()
            && approval.subject.sub == claims.sub
            && approval.subject.backend == *backend
            && approval.subject.expires_at > now;
        let reason = if matched {
            WriteSpend::Selected
        } else {
            WriteSpend::BindingMismatch
        };
        tracing::info!(
            txn = %key.0,
            backend = %approval.subject.backend,
            ?reason,
            "staged write approval spent"
        );
        matched.then_some(approval)
    }

    pub(super) fn grant(
        &self,
        claims: &DelegationClaims,
        actor: &SpiffeId,
        registry: &Registry,
        now: UnixMillis,
    ) -> Option<VerifiedTaskGrant> {
        let grants = self.grants.lock().ok()?;
        let grant = grants.get(&(claims.txn.clone(), actor.clone()))?;
        (grant.registry_digest() == *registry.digest()
            && grant.applies_to(&claims.txn, &claims.sub, actor, now))
        .then(|| grant.clone())
    }
}

impl<X: ExchangeSource> Deployment<X> {
    /// Install a grant from the owner ceremony or the registered workflow
    /// verifier. A grant covers only its signed tree, workload and Registry.
    /// Refuse replacement while live, so replay cannot restore earlier bounds.
    /// Returns false on a conflicting, stale or full store.
    #[must_use]
    pub fn install_task_grant(&self, grant: VerifiedTaskGrant) -> bool {
        self.install_task_grant_checked(grant).is_some()
    }

    /// Like [`Self::install_task_grant`], returning `Some(true)` if a new grant
    /// was inserted, `Some(false)` if an identical grant was already present,
    /// and `None` if refused.
    pub(crate) fn install_task_grant_checked(&self, grant: VerifiedTaskGrant) -> Option<bool> {
        let trust = self.shared.trust.read().ok()?;
        let registry = &trust.registry;
        let mut grants = self.shared.authority.grants.lock().ok()?;
        let now = self.shared.now();
        if grant.registry_digest() != *registry.digest()
            || grant.issued_at() > now
            || grant.expires_at() <= now
        {
            return None;
        }
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        let key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&key) {
            return (existing.digest() == grant.digest()).then_some(false);
        }
        let actor_grants = grants.keys().filter(|(_, actor)| actor == &key.1).count();
        if grants.len() >= CAPACITY || actor_grants >= MAX_GRANTS_PER_ACTOR {
            return None;
        }
        grants.insert(key, grant);
        Some(true)
    }

    /// Reserve the two local slots under the same locks used by readers.
    /// Neither slot may be visible until the in-process Token Service accepts
    /// the ticket. Its synchronous hold takes only the service lock and does
    /// not call back into the deployment. No fallible local step follows it.
    pub(crate) fn commit_prepared_approval(
        &self,
        grant: VerifiedTaskGrant,
        prepared: PreparedWrite,
        ticket: Ticket,
        endpoint: &tatarus_tokend::TokenEndpoint,
    ) -> Result<(), HostError> {
        // Lock order: trust, grants, writes, Token Service.
        let trust = self
            .shared
            .trust
            .read()
            .map_err(|_| HostError::Unavailable)?;
        let registry = &trust.registry;
        let mut grants = self
            .shared
            .authority
            .grants
            .lock()
            .map_err(|_| HostError::Unavailable)?;
        let mut writes = self
            .shared
            .authority
            .writes
            .lock()
            .map_err(|_| HostError::Unavailable)?;
        let now = self.shared.now();
        if grant.registry_digest() != *registry.digest()
            || !grant.applies_to(
                &prepared.key.0,
                &prepared.write.subject.sub,
                &prepared.key.1,
                now,
            )
            || prepared.write.registry != *registry.digest()
            || prepared.write.subject.expires_at <= now
            || prepared.write.h != *ticket.h()
        {
            return Err(HostError::Unavailable);
        }
        grants
            .retain(|_, old| old.expires_at() > now && old.registry_digest() == *registry.digest());
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());

        let grant_key = (grant.txn().clone(), grant.subject().actor.clone());
        if let Some(existing) = grants.get(&grant_key) {
            if existing.digest() != grant.digest() {
                return Err(HostError::Unavailable);
            }
        } else {
            let actor_grants = grants
                .keys()
                .filter(|(_, actor)| actor == &grant_key.1)
                .count();
            if grants.len() >= CAPACITY || actor_grants >= MAX_GRANTS_PER_ACTOR {
                return Err(HostError::Unavailable);
            }
        }
        let actor_writes = writes
            .keys()
            .filter(|(_, actor, _)| actor == &prepared.key.1)
            .count();
        if writes.len() >= CAPACITY
            || actor_writes >= MAX_WRITES_PER_ACTOR
            || writes.contains_key(&prepared.key)
        {
            return Err(HostError::Unavailable);
        }
        endpoint
            .hold_approval_ticket(ticket)
            .map_err(|_| HostError::TokenService)?;
        grants.entry(grant_key).or_insert(grant);
        writes.insert(prepared.key, prepared.write);
        Ok(())
    }
}

/// The verified write remains private until its matching ticket is held.
pub(crate) struct PreparedWrite {
    key: WriteKey,
    write: ApprovedWrite,
}

impl PreparedWrite {
    /// Keep the transaction and preview binding for the Token Service, but
    /// leave every actual policy hold outstanding for the Engine.
    pub(crate) fn withhold_policy_approvals(&mut self) {
        self.write.rules = VerifiedApprovals::none();
    }
}

impl<X: ExchangeSource> Deployment<X> {
    /// Validates an approved write against the exact canonical MCP message and
    /// Registry without publishing it into [`Authority`].
    pub(crate) fn prepare_approved_write(
        &self,
        ticket: &mut Ticket,
        exclusions: &ExclusionContext,
        body: &[u8],
        proof: String,
    ) -> Result<PreparedWrite, ApprovalError> {
        let invalid = || ApprovalError::Invalid("unbound write approval");
        let now = self.shared.now();
        let trust = self.trust();
        let registry = &trust.registry;
        let mut subject = ticket.subject().clone();
        let tool = registry
            .tool_at(&subject.backend, &subject.tool, now)
            .ok_or_else(invalid)?;
        let backend = registry
            .backend_by_name(&subject.backend)
            .ok_or_else(invalid)?;
        let request = parse(body, &Limits::DEFAULT).map_err(|_| invalid())?;
        if proof.is_empty()
            || proof.len() > 16 * 1024
            || request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || request.get("method").and_then(Value::as_str) != Some("tools/call")
            || request.pointer("/params/name").and_then(Value::as_str) != Some(tool.name.as_str())
            || to_canonical_bytes(&request) != body
            || tool.effect() != tatarus_core::Effect::Additive
            || tool.action_classes().is_high_impact()
            || !tool.backend_enforces_preview_digest
            || !(tool.preview_supported == Some(true) || tool.preview_tool.is_some())
        {
            return Err(invalid());
        }
        let PreviewBinding::Digest {
            digest: preview,
            enforced_at_commit: true,
        } = subject.preview
        else {
            return Err(invalid());
        };

        subject.arguments = request
            .pointer("/params/arguments")
            .cloned()
            .ok_or_else(invalid)?;
        let key = tool
            .idempotency_key_argument
            .as_deref()
            .ok_or_else(invalid)?;
        subject.idempotency_key = Some(
            subject
                .arguments
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(invalid)?
                .to_owned(),
        );
        subject.tool_pin = tool.pin.digest;
        subject.target = backend.resource.clone();
        let actor = subject.actor_chain.last().ok_or_else(invalid)?;
        let caller = RetryCaller {
            sub: &subject.sub,
            actor,
            txn: &subject.txn,
        };
        let rules = ticket.verify_for_engine(&subject, caller, registry, exclusions, now)?;
        let key = (subject.txn.clone(), actor.clone(), sha256(body));
        Ok(PreparedWrite {
            key,
            write: ApprovedWrite {
                registry: *registry.digest(),
                subject,
                rules,
                h: *ticket.h(),
                preview,
                proof,
            },
        })
    }

    /// Check the approved retry against the exact canonical MCP message.
    /// The verifier then hands the same ticket to the Token Service. The
    /// agent's proof is checked there against these bytes and its own SVID.
    ///
    /// # Errors
    /// Refuses stale or mismatched evidence, an unsupported write, a second
    /// outstanding approval for this call, or an unavailable store.
    pub fn stage_approved_write(
        &self,
        ticket: &mut Ticket,
        exclusions: &ExclusionContext,
        body: &[u8],
        proof: String,
    ) -> Result<(), ApprovalError> {
        let invalid = || ApprovalError::Invalid("unbound write approval");
        let prepared = self.prepare_approved_write(ticket, exclusions, body, proof)?;
        let trust = self.shared.trust.read().map_err(|_| invalid())?;
        let registry = &trust.registry;
        let mut writes = self.shared.authority.writes.lock().map_err(|_| invalid())?;
        let now = self.shared.now();
        if prepared.write.registry != *registry.digest() || prepared.write.subject.expires_at <= now
        {
            return Err(invalid());
        }
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());
        let actor_writes = writes
            .keys()
            .filter(|(_, actor, _)| actor == &prepared.key.1)
            .count();
        if writes.len() >= CAPACITY
            || actor_writes >= MAX_WRITES_PER_ACTOR
            || writes.contains_key(&prepared.key)
        {
            return Err(invalid());
        }
        writes.insert(prepared.key, prepared.write);
        Ok(())
    }

    /// Computes the live policy bundle version digest for a call between
    /// `actor_namespace` and `backend_namespace`, matching Gate 5.
    pub(crate) fn policy_version_for(
        &self,
        actor_namespace: &tatarus_core::Namespace,
        backend_namespace: &tatarus_core::Namespace,
    ) -> Option<Sha256Digest> {
        self.shared
            .inspect_engine(|engine| engine.policy_version_for(actor_namespace, backend_namespace))
            .ok()
            .flatten()
    }

    /// Runs `f` while holding the live trust bundle's read lock, supplying
    /// the current signed Registry digest and clock timestamp so callers can
    /// synchronize registry-bound state against concurrent reloads.
    pub(crate) fn with_live_registry<R>(
        &self,
        f: impl FnOnce(&Sha256Digest, UnixMillis) -> R,
    ) -> Option<R> {
        let trust = self.shared.trust.read().ok()?;
        let now = self.shared.now();
        Some(f(trust.registry.digest(), now))
    }

    /// Re-verifies revocation freshness and absence of kills across every
    /// tenant scope for a ceremony before staging its approved write.
    pub(crate) fn check_ceremony_not_revoked(
        &self,
        check: &CeremonyRevocationCheck<'_>,
    ) -> Result<(), CeremonyAssessError> {
        let mut scopes = std::collections::BTreeSet::new();
        scopes.insert(self.shared.tenant().to_owned());
        scopes.insert(check.backend_namespace.as_str().to_owned());
        if let Some(ns) = check.peer.spiffe_id().namespace() {
            scopes.insert(ns.as_str().to_owned());
        }
        let mut selectors = Vec::new();
        for tenant in scopes {
            let selector = |kind: tatarus_revocation_state::revocation::Kind, value: String| {
                tatarus_revocation_state::revocation::Selector {
                    tenant: tenant.clone(),
                    kind,
                    value,
                }
            };
            selectors.push(selector(
                tatarus_revocation_state::revocation::Kind::Workload,
                check.peer.spiffe_id().as_str().to_owned(),
            ));
            if let Some(pod) = check.peer.pod_uid() {
                selectors.push(selector(
                    tatarus_revocation_state::revocation::Kind::Instance,
                    pod.as_str().to_owned(),
                ));
            }
            selectors.push(selector(
                tatarus_revocation_state::revocation::Kind::Transaction,
                check.txn.as_str().to_owned(),
            ));
            selectors.push(selector(
                tatarus_revocation_state::revocation::Kind::User,
                check.sub.to_string(),
            ));
            selectors.push(selector(
                tatarus_revocation_state::revocation::Kind::LogicalAgent,
                check.agent_name.as_str().to_owned(),
            ));
            selectors.push(selector(
                tatarus_revocation_state::revocation::Kind::Backend,
                check.backend.as_str().to_owned(),
            ));
            selectors.push(tatarus_revocation_state::revocation::Selector::tool(
                &tenant,
                check.backend,
                check.tool,
            ));
        }
        let view = self
            .shared
            .with_replica(|replica| replica.view(&selectors, None, std::time::Instant::now()))
            .map_err(|_| CeremonyAssessError::Unavailable)?
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        if view.listed {
            return Err(CeremonyAssessError::Revoked);
        }
        if !matches!(
            view.freshness,
            tatarus_pep::Freshness::Fresh | tatarus_pep::Freshness::Warning
        ) {
            return Err(CeremonyAssessError::Unavailable);
        }
        Ok(())
    }

    /// Evaluates a proposed write ceremony strictly from the processor's own
    /// mTLS peer verification, delegation JWT verification, revocation replica,
    /// signed Registry, relationship gate, OPA advisor, and live Cedar
    /// `PolicyStore` without mutating engine budgets or grant counters.
    pub(crate) fn assess_write_ceremony(
        &self,
        peer: &tatarus_net::PeerIdentity,
        route: &tatarus_core::RouteId,
        subject_token: &str,
        body: &[u8],
    ) -> Result<AssessedWriteCeremony, CeremonyAssessError> {
        let pod = peer.pod_uid().ok_or(CeremonyAssessError::Unauthenticated)?;
        let trust = self.shared.trust();
        let now = self.shared.now();
        let agent = trust
            .registry
            .agent_by_spiffe_id(peer.spiffe_id())
            .cloned()
            .ok_or(CeremonyAssessError::Unauthenticated)?;
        let actor_namespace = agent
            .spiffe_id
            .namespace()
            .ok_or(CeremonyAssessError::Unauthenticated)?;

        let config = self.shared.config();
        let server = tatarus_token_service::OAuthResourceServer::new(
            agent.resource.clone(),
            config.issuer.clone(),
            config.token_service.clone(),
        )
        .with_resource_spiffe(agent.spiffe_id.clone());
        let binding = tatarus_token_service::PeerBinding {
            spiffe_id: peer.spiffe_id(),
            pod_uid: pod,
            cnf: tatarus_token::Confirmation::SvidThumbprint(*peer.certificate_thumbprint()),
        };
        let verified_token = server
            .verify_access_token(
                Some(subject_token),
                &trust.working_certificates,
                &trust.roots,
                &binding,
                None,
                now,
            )
            .map_err(|_| CeremonyAssessError::Unauthenticated)?;
        let claims = verified_token.into_claims();

        let route_entry = trust
            .registry
            .route(route)
            .ok_or(CeremonyAssessError::InvalidRequest("unknown_route"))?;
        let backend = trust
            .registry
            .backend_by_name(&route_entry.backend)
            .ok_or(CeremonyAssessError::InvalidRequest("unknown_backend"))?;

        let parsed = parse(body, &Limits::DEFAULT)
            .map_err(|_| CeremonyAssessError::InvalidRequest("malformed_body"))?;
        if to_canonical_bytes(&parsed) != body
            || parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || parsed.get("method").and_then(Value::as_str) != Some("tools/call")
            || parsed.get("id").is_none()
        {
            return Err(CeremonyAssessError::InvalidRequest("invalid_mcp_call"));
        }
        let tool_name_raw = parsed
            .pointer("/params/name")
            .and_then(Value::as_str)
            .ok_or(CeremonyAssessError::InvalidRequest("missing_tool"))?;
        let tool_name = tatarus_core::ToolName::parse(tool_name_raw)
            .map_err(|_| CeremonyAssessError::InvalidRequest("invalid_tool"))?;
        let arguments = parsed
            .pointer("/params/arguments")
            .cloned()
            .ok_or(CeremonyAssessError::InvalidRequest("missing_arguments"))?;
        let arguments_obj = arguments
            .as_object()
            .ok_or(CeremonyAssessError::InvalidRequest("invalid_arguments"))?;
        if !tatarus_mcp::matches_forwarded_tools_call(body, &tool_name, &arguments) {
            return Err(CeremonyAssessError::InvalidRequest("invalid_mcp_call"));
        }

        trust
            .registry
            .assure_tool_call(route, &tool_name, now)
            .map_err(|_| CeremonyAssessError::PolicyDenied)?;
        let tool = trust
            .registry
            .tool_at(&backend.name, &tool_name, now)
            .ok_or(CeremonyAssessError::PolicyDenied)?;
        let scope = trust
            .registry
            .scope_of_at(&backend.name, &tool.name, now)
            .cloned()
            .ok_or(CeremonyAssessError::PolicyDenied)?;
        if backend.agentic()
            || (tool.name.as_str() == "annotate_record") != (scope.as_str() == "records:write")
            || tool.effect() != tatarus_core::Effect::Additive
            || tool.action_classes().is_high_impact()
            || tool.is_irreversible_at(backend, now)
            || !tool.backend_enforces_preview_digest
            || !(tool.preview_supported == Some(true) || tool.preview_tool.is_some())
            || !tool.idempotent()
        {
            return Err(CeremonyAssessError::PolicyDenied);
        }
        // The exchange releases this write only against its signed task. Refuse
        // before a person is asked to approve a call it would then refuse.
        if tool.name.as_str() == "annotate_record" && !self.exchange.carries_annotation_task() {
            return Err(CeremonyAssessError::NoAnnotationTask);
        }
        let idempotency_arg = tool
            .idempotency_key_argument
            .as_deref()
            .ok_or(CeremonyAssessError::PolicyDenied)?;
        let idempotency_key = arguments_obj
            .get(idempotency_arg)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(CeremonyAssessError::InvalidRequest(
                "missing_idempotency_key",
            ))?
            .to_owned();
        if !trust
            .registry
            .maximum_grants(&agent.name)
            .contains(&(&backend.name, &scope))
        {
            return Err(CeremonyAssessError::PolicyDenied);
        }

        self.check_ceremony_not_revoked(&CeremonyRevocationCheck {
            peer,
            sub: &claims.sub,
            txn: &claims.txn,
            agent_name: &agent.name,
            backend: &backend.name,
            backend_namespace: &backend.namespace,
            tool: &tool.name,
        })?;

        let input_schema = tool
            .definition
            .get("inputSchema")
            .ok_or(CeremonyAssessError::PolicyDenied)?;
        let schema = tatarus_schema::compile(input_schema, &tatarus_schema::Limits::DEFAULT)
            .map_err(|_| CeremonyAssessError::PolicyDenied)?;
        let raw_arguments = to_canonical_bytes(&arguments);
        let (index, zone_key) = self.shared.zones();
        let arg_zones = tatarus_engine::derive_arg_zones(&raw_arguments, index, zone_key)
            .map_err(|_| CeremonyAssessError::InvalidRequest("invalid_arguments"))?;
        let mut trace_bytes = tatarus_crypto::random::random_array::<16>()
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        if trace_bytes.iter().all(|b| *b == 0) {
            trace_bytes[15] = 1;
        }
        let trace_hex: String = trace_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let trace_id = tatarus_core::TraceId::parse(&trace_hex)
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        let op_bytes = tatarus_crypto::random::random_array::<16>()
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        let operation_id = tatarus_core::OperationId::from_random(op_bytes);

        let relationship = self
            .shared
            .relationship()
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        let verified_record = if let Some(gate) = relationship {
            match gate.check(&super::relationship::RelationshipCheckInput {
                route,
                backend: &backend.name,
                subject: &claims.sub,
                task_id_raw: claims.txn.as_str(),
                arguments: arguments_obj,
                tool_name: &tool.name,
                tool_effect: tool.effect(),
                trace_id: &trace_id,
                clock: self.shared.clock(),
            }) {
                Ok(proof) => proof,
                Err(refusal) => {
                    return Err(
                        if refusal.reason == tatarus_core::Reason::DependencyUnavailable {
                            CeremonyAssessError::Unavailable
                        } else {
                            CeremonyAssessError::PolicyDenied
                        },
                    );
                }
            }
        } else {
            None
        };

        let mut opa = self
            .shared
            .advisor()
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        let consult_advisor = opa.is_some();
        let advisor: &mut dyn tatarus_engine::PolicyAdvisorPort = match &mut opa {
            Some(opa) => opa,
            None => &mut tatarus_engine::NoOpAdvisor,
        };
        let tree_taint = self
            .shared
            .taint_view(Some(actor_namespace.clone()), &claims.txn, now);
        let task_grant =
            self.shared
                .authority
                .grant(&claims, &agent.spiffe_id, &trust.registry, now);
        let has_task_grant = task_grant.is_some();
        let target = tatarus_pep::Target {
            audience: Some(backend.resource.clone()),
            kind: tatarus_pep::TargetKind::Tool,
            classes: tool.action_classes(),
            effect: tool.effect(),
        };
        let engine_req = tatarus_engine::EngineCallRequest {
            tenant_id: self.shared.tenant(),
            trace_id: &trace_id,
            txn: &claims.txn,
            principal: tatarus_policy::Principal {
                id: agent.spiffe_id.clone(),
                entry: agent.name.clone(),
                trust_tier: agent.trust_tier(),
                autonomy_level: agent.autonomy_level(),
            },
            action: tatarus_policy::PolicyAction::ToolsCall,
            tool: tatarus_policy::Tool {
                namespace: backend.namespace.clone(),
                backend: backend.name.clone(),
                name: tool.name.clone(),
                classes: tool.action_classes(),
                effect: tool.effect(),
                server_trust_tier: backend.trust_tier(),
                agentic: backend.agentic(),
            },
            schema: &schema,
            raw_arguments_json: &raw_arguments,
            arg_zones,
            sub: claims.sub.clone(),
            pod: Some(pod.clone()),
            scope: claims.scope.names().cloned().collect(),
            tree_taint,
            registry: trust.registry.clone(),
            route: Some(route),
            request_payload: body,
            task_grant,
            mode: tatarus_core::EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: claims.hops_left,
            key_custody: trust.roots.custody(),
            approved_rules: VerifiedApprovals::none(),
            estimated_budget_units: self.shared.config().estimated_units,
            outage_share: tatarus_engine::OutageShare::CONNECTED,
            consult_advisor,
            operation_id,
            target,
            hold_ticket_id: None,
        };
        let record_proof = super::relationship::ScopedRecordProof::install(verified_record);
        let assessment = self
            .shared
            .engine()
            .assess_for_approval(&engine_req, advisor, self.shared.clock())
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        drop(record_proof);

        let (policy_version, holds, supplemental) = match assessment {
            tatarus_engine::ApprovalAssessment::Deny { .. } => {
                return Err(CeremonyAssessError::PolicyDenied);
            }
            tatarus_engine::ApprovalAssessment::Outage { .. } => {
                return Err(CeremonyAssessError::Unavailable);
            }
            tatarus_engine::ApprovalAssessment::Hold {
                policy_version,
                cedar_holds,
                advisor_hold,
            } => {
                let mut by_rule: BTreeMap<tatarus_core::RuleId, tatarus_approval::HoldingRule> =
                    BTreeMap::new();
                if let Some(cedar) = cedar_holds {
                    for hold in cedar.iter() {
                        by_rule.insert(
                            hold.rule().clone(),
                            tatarus_approval::HoldingRule {
                                rule: hold.rule().clone(),
                                approvers: hold.approvers().clone(),
                                approver_count: hold.approver_count(),
                                code_mode: hold.code_mode(),
                            },
                        );
                    }
                }
                if let Some(adv) = advisor_hold {
                    let code_mode = if adv.approver_count == tatarus_policy::ApproverCount::Two {
                        tatarus_policy::CodeMode::Entry
                    } else {
                        tatarus_policy::CodeMode::Compare
                    };
                    if let Some(existing) = by_rule.get_mut(&adv.rule_id) {
                        if existing.approvers != adv.approvers {
                            return Err(CeremonyAssessError::PolicyDenied);
                        }
                        existing.approver_count = existing.approver_count.max(adv.approver_count);
                        existing.code_mode = existing.code_mode.max(code_mode);
                    } else {
                        by_rule.insert(
                            adv.rule_id.clone(),
                            tatarus_approval::HoldingRule {
                                rule: adv.rule_id,
                                approvers: adv.approvers,
                                approver_count: adv.approver_count,
                                code_mode,
                            },
                        );
                    }
                }
                if by_rule.is_empty() {
                    return Err(CeremonyAssessError::PolicyDenied);
                }
                (policy_version, by_rule.into_values().collect(), false)
            }
            tatarus_engine::ApprovalAssessment::Allow { policy_version } => {
                // Even when Cedar permits an in-grant additive write, Gate 5
                // (`seal_dispatch`) still requires an approved write ticket.
                // Require an explicit user subject and installed task grant,
                // and mark the confirmation supplemental so `/commit` stages
                // `VerifiedApprovals::none()`.
                if !matches!(claims.sub, tatarus_core::Subject::User(_)) || !has_task_grant {
                    return Err(CeremonyAssessError::PolicyDenied);
                }
                let rule = tatarus_core::RuleId::parse("pilot::confirm-write")
                    .map_err(|_| CeremonyAssessError::Unavailable)?;
                let hold = tatarus_approval::HoldingRule {
                    rule,
                    approvers: tatarus_policy::Approvers::SelfUser,
                    approver_count: tatarus_policy::ApproverCount::One,
                    code_mode: tatarus_policy::CodeMode::Compare,
                };
                (policy_version, vec![hold], true)
            }
        };

        // ApprovalSubject lists the root actor first and the current leaf actor
        // last, matching TokenService::exchange_approval_digest and
        // Deployment::prepare_approved_write.
        let mut actor_chain: Vec<SpiffeId> = std::iter::once(&agent.spiffe_id)
            .chain(
                claims
                    .act
                    .iter()
                    .flat_map(tatarus_token::ActorChain::actors),
            )
            .cloned()
            .collect();
        actor_chain.reverse();

        let tree_taint_flags = match tree_taint {
            tatarus_core::TaintView::Known(flags) => Some(flags),
            tatarus_core::TaintView::Assumed | tatarus_core::TaintView::Unknown => {
                Some(tatarus_core::TaintFlags::ALL)
            }
        };

        Ok(AssessedWriteCeremony {
            registry_digest: *trust.registry.digest(),
            tenant: backend.namespace.clone(),
            actor_namespace,
            backend_namespace: backend.namespace.clone(),
            agent_name: agent.name,
            backend: backend.name.clone(),
            tool: tool.name.clone(),
            tool_pin: tool.pin.digest,
            target: backend.resource.clone(),
            action_classes: tool.action_classes(),
            effect: tool.effect(),
            arguments,
            idempotency_key,
            scope,
            sub: claims.sub,
            txn: claims.txn,
            actor: agent.spiffe_id,
            actor_chain,
            policy_version,
            holds,
            supplemental,
            tree_taint: tree_taint_flags,
            now,
        })
    }

    /// Stages an approved write verified over pinned mTLS against the Token
    /// Service's Approval Desk (`tokend:8444`) into [`Authority`].
    ///
    /// The Token Service holds the actual opaque [`Ticket`] in memory and
    /// independently verifies the ticket, WAL `DispatchIntent`, canonical
    /// request bytes, and request-bound agent proof before minting a token.
    ///
    /// # Errors
    /// Refuses stale Registry digests, expired subjects, malformed canonical
    /// bodies or proofs, duplicate staged keys, or exhausted capacity.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_remote_approved_write(
        &self,
        registry_digest: Sha256Digest,
        subject: ApprovalSubject,
        rules: VerifiedApprovals,
        h: Sha256Digest,
        preview: Sha256Digest,
        body: &[u8],
        proof: String,
    ) -> Result<(), StageRemoteWriteError> {
        if proof.is_empty() || proof.len() > 16 * 1024 {
            return Err(StageRemoteWriteError::StaleOrInvalid);
        }
        let parsed =
            parse(body, &Limits::DEFAULT).map_err(|_| StageRemoteWriteError::StaleOrInvalid)?;
        if to_canonical_bytes(&parsed) != body
            || parsed.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || parsed.get("method").and_then(Value::as_str) != Some("tools/call")
            || parsed.pointer("/params/name").and_then(Value::as_str) != Some(subject.tool.as_str())
        {
            return Err(StageRemoteWriteError::StaleOrInvalid);
        }
        let actor = subject
            .actor_chain
            .last()
            .ok_or(StageRemoteWriteError::StaleOrInvalid)?
            .clone();
        let key = (subject.txn.clone(), actor, sha256(body));

        let trust = self
            .shared
            .trust
            .read()
            .map_err(|_| StageRemoteWriteError::Unavailable)?;
        let registry = &trust.registry;
        let mut writes = self
            .shared
            .authority
            .writes
            .lock()
            .map_err(|_| StageRemoteWriteError::Unavailable)?;
        let now = self.shared.now();
        if registry_digest != *registry.digest() || subject.expires_at <= now {
            return Err(StageRemoteWriteError::StaleOrInvalid);
        }
        writes.retain(|_, w| w.subject.expires_at > now && w.registry == *registry.digest());
        let actor_writes = writes
            .keys()
            .filter(|(_, actor, _)| actor == &key.1)
            .count();
        if writes.contains_key(&key) {
            return Err(StageRemoteWriteError::Duplicate);
        }
        if writes.len() >= CAPACITY || actor_writes >= MAX_WRITES_PER_ACTOR {
            return Err(StageRemoteWriteError::CapacityExhausted);
        }
        writes.insert(
            key,
            ApprovedWrite {
                registry: registry_digest,
                subject,
                rules,
                h,
                preview,
                proof,
            },
        );
        Ok(())
    }

    /// Cross-checks recorded approvals returned by `tokend`'s Approval Desk
    /// against the processor's live signed Registry, separation-of-duties
    /// exclusions (`sub` and `actor_chain` owners on group holds), case-folded
    /// `PersonId` identity, and `distinct_person_across_rules` disjoint
    /// assignment.
    pub(crate) fn verify_ceremony_approvals(
        &self,
        registry_digest: &Sha256Digest,
        subject: &ApprovalSubject,
        holds: &[tatarus_approval::HoldingRule],
        recorded: &[tatarus_approval_verifier::wire::ApprovalWire],
    ) -> Result<bool, CeremonyAssessError> {
        let trust = self
            .shared
            .trust
            .read()
            .map_err(|_| CeremonyAssessError::Unavailable)?;
        let registry = &trust.registry;
        if *registry_digest != *registry.digest() {
            return Err(CeremonyAssessError::InvalidRequest("stale_registry"));
        }
        Ok(approvals_satisfy_holds_in_registry(
            subject, holds, recorded, registry,
        ))
    }
}

/// Failure category when staging a verified remote write approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageRemoteWriteError {
    /// Registry digest or subject expiry is stale, or the request/proof is invalid.
    StaleOrInvalid,
    /// Processor trust or authority lock is unavailable.
    Unavailable,
    /// Staged write capacity is temporarily exhausted.
    CapacityExhausted,
    /// An unconsumed staged write already exists for `(txn, actor, sha256(body))`.
    Duplicate,
}

fn approvals_satisfy_holds_in_registry(
    subject: &ApprovalSubject,
    holds: &[tatarus_approval::HoldingRule],
    recorded: &[tatarus_approval_verifier::wire::ApprovalWire],
    registry: &Registry,
) -> bool {
    if holds.is_empty() {
        return false;
    }
    let hold_rules: std::collections::BTreeSet<&str> =
        holds.iter().map(|hold| hold.rule.as_str()).collect();
    if recorded
        .iter()
        .any(|approval| !hold_rules.contains(approval.rule.as_str()))
    {
        return false;
    }
    let mut chain_owners = std::collections::BTreeSet::new();
    for spiffe_id in &subject.actor_chain {
        let Some(agent) = registry.agent_by_spiffe_id(spiffe_id) else {
            return false;
        };
        chain_owners.insert(agent.owner.as_str().to_ascii_lowercase());
    }

    let mut eligible_by_rule: BTreeMap<&str, std::collections::BTreeSet<String>> = BTreeMap::new();
    for hold in holds {
        let mut candidates = std::collections::BTreeSet::new();
        for approval in recorded {
            if approval.rule != hold.rule.as_str() {
                continue;
            }
            let Ok(person) = tatarus_core::PersonId::parse(&approval.person) else {
                return false;
            };
            let Some(entry) = registry.approver_by_person(&person) else {
                continue;
            };
            if entry.revoked {
                continue;
            }
            let canonical_person = entry.person.as_str().to_ascii_lowercase();
            let eligible = match &hold.approvers {
                tatarus_policy::Approvers::SelfUser => match &subject.sub {
                    tatarus_core::Subject::User(sub_user) => entry.user.as_ref() == Some(sub_user),
                    _ => false,
                },
                tatarus_policy::Approvers::Group { group, .. } => {
                    let sub_ok = match &subject.sub {
                        tatarus_core::Subject::User(sub_user) => {
                            entry.user.as_ref().is_some_and(|u| u != sub_user)
                        }
                        _ => true,
                    };
                    let owner_ok = !chain_owners.contains(&canonical_person);
                    let in_group = registry.group_members(group).is_some_and(|members| {
                        members
                            .iter()
                            .any(|m| m.as_str().to_ascii_lowercase() == canonical_person)
                    });
                    sub_ok && owner_ok && in_group
                }
            };
            if eligible {
                candidates.insert(canonical_person);
            }
        }
        if candidates.len() < usize::from(hold.approver_count.get()) {
            return false;
        }
        eligible_by_rule.insert(hold.rule.as_str(), candidates);
    }

    assign_holds(holds, &eligible_by_rule)
}

fn assign_holds(
    holds: &[tatarus_approval::HoldingRule],
    eligible_by_rule: &BTreeMap<&str, std::collections::BTreeSet<String>>,
) -> bool {
    // Enforce `distinct_person_across_rules: true` using polynomial augmenting-path
    // bipartite matching (matching `tatarus-approval`'s `Ticket` check). Only
    // `Approvers::Group` holds compete across rules; `SelfUser` holds are exempt
    // because the requesting user must satisfy every `SelfUser` hold.
    let mut seats: Vec<&std::collections::BTreeSet<String>> = Vec::new();
    for hold in holds {
        let Some(candidates) = eligible_by_rule.get(hold.rule.as_str()) else {
            return false;
        };
        let needed = usize::from(hold.approver_count.get());
        if candidates.len() < needed {
            return false;
        }
        if matches!(hold.approvers, tatarus_policy::Approvers::SelfUser) {
            continue;
        }
        seats.extend(std::iter::repeat_n(candidates, needed));
    }
    every_seat_gets_a_different_person(&seats)
}

fn every_seat_gets_a_different_person(seats: &[&std::collections::BTreeSet<String>]) -> bool {
    let mut holder: BTreeMap<&str, usize> = BTreeMap::new();
    (0..seats.len()).all(|seat| {
        let mut tried: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        seat_by_augmenting_path(seat, seats, &mut holder, &mut tried)
    })
}

fn seat_by_augmenting_path<'a>(
    seat: usize,
    seats: &[&'a std::collections::BTreeSet<String>],
    holder: &mut BTreeMap<&'a str, usize>,
    tried: &mut std::collections::BTreeSet<&'a str>,
) -> bool {
    let Some(people) = seats.get(seat) else {
        return false;
    };
    for person in *people {
        let key = person.as_str();
        if !tried.insert(key) {
            continue;
        }
        let free = match holder.get(key).copied() {
            None => true,
            Some(other) => seat_by_augmenting_path(other, seats, holder, tried),
        };
        if free {
            holder.insert(key, seat);
            return true;
        }
    }
    false
}

/// Verified facts derived exclusively from the processor's own Registry,
/// delegation token verifier, revocation replica, and Decision Engine for a
/// write ceremony.
pub(crate) struct AssessedWriteCeremony {
    pub(crate) registry_digest: Sha256Digest,
    pub(crate) tenant: tatarus_core::Namespace,
    pub(crate) actor_namespace: tatarus_core::Namespace,
    pub(crate) backend_namespace: tatarus_core::Namespace,
    pub(crate) agent_name: BackendName,
    pub(crate) backend: BackendName,
    pub(crate) tool: tatarus_core::ToolName,
    pub(crate) tool_pin: Sha256Digest,
    pub(crate) target: tatarus_core::ResourceUri,
    pub(crate) action_classes: tatarus_core::ActionClasses,
    pub(crate) effect: tatarus_core::Effect,
    pub(crate) arguments: Value,
    pub(crate) idempotency_key: String,
    pub(crate) scope: tatarus_core::ScopeName,
    pub(crate) sub: tatarus_core::Subject,
    pub(crate) txn: Txn,
    pub(crate) actor: SpiffeId,
    pub(crate) actor_chain: Vec<SpiffeId>,
    pub(crate) policy_version: Sha256Digest,
    pub(crate) holds: Vec<tatarus_approval::HoldingRule>,
    pub(crate) supplemental: bool,
    pub(crate) tree_taint: Option<tatarus_core::TaintFlags>,
    pub(crate) now: UnixMillis,
}

/// Why a write ceremony could not be assessed or committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CeremonyAssessError {
    Unauthenticated,
    Revoked,
    PolicyDenied,
    /// The call is `annotate_record` and no annotation task is configured.
    NoAnnotationTask,
    InvalidRequest(&'static str),
    Unavailable,
}

/// Verified selectors checked against the live revocation replica for a
/// write ceremony.
pub(crate) struct CeremonyRevocationCheck<'a> {
    pub(crate) peer: &'a tatarus_net::PeerIdentity,
    pub(crate) sub: &'a tatarus_core::Subject,
    pub(crate) txn: &'a Txn,
    pub(crate) agent_name: &'a BackendName,
    pub(crate) backend: &'a BackendName,
    pub(crate) backend_namespace: &'a tatarus_core::Namespace,
    pub(crate) tool: &'a tatarus_core::ToolName,
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use tatarus_approval::{ApproverCount, CodeMode, HoldingRule};
    use tatarus_core::{GroupName, RuleId};
    use tatarus_policy::Approvers;

    use super::{assign_holds, every_seat_gets_a_different_person};

    fn group_hold(rule: &str, count: ApproverCount) -> HoldingRule {
        HoldingRule {
            rule: RuleId::parse(rule).unwrap(),
            approvers: Approvers::Group {
                group: GroupName::parse("finance-approvers").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: count,
            code_mode: CodeMode::Compare,
        }
    }

    fn self_hold(rule: &str) -> HoldingRule {
        HoldingRule {
            rule: RuleId::parse(rule).unwrap(),
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
            code_mode: CodeMode::Compare,
        }
    }

    #[test]
    fn bipartite_matcher_requires_disjoint_assignment_in_polynomial_time() {
        let a_or_b = BTreeSet::from(["person:a".to_owned(), "person:b".to_owned()]);
        let only_a = BTreeSet::from(["person:a".to_owned()]);
        let b_or_c = BTreeSet::from(["person:b".to_owned(), "person:c".to_owned()]);

        assert!(every_seat_gets_a_different_person(&[&a_or_b, &only_a]));
        assert!(!every_seat_gets_a_different_person(&[&only_a, &only_a]));
        assert!(every_seat_gets_a_different_person(&[
            &a_or_b, &only_a, &b_or_c
        ]));
        assert!(!every_seat_gets_a_different_person(&[
            &a_or_b, &a_or_b, &only_a
        ]));

        // Hall-violating instance: 14 one-approver rules sharing the same 13
        // candidates would trigger billions of calls with naive backtracking.
        let thirteen: BTreeSet<String> = (0..13).map(|i| format!("person:p{i:02}")).collect();
        let fourteen_seats = vec![&thirteen; 14];
        assert!(!every_seat_gets_a_different_person(&fourteen_seats));
    }

    #[test]
    fn self_user_holds_are_exempt_from_cross_rule_uniqueness() {
        let alice = BTreeSet::from(["person:alice".to_owned()]);
        let a_or_b = BTreeSet::from(["person:a".to_owned(), "person:b".to_owned()]);
        let only_a = BTreeSet::from(["person:a".to_owned()]);
        let abc = BTreeSet::from([
            "person:a".to_owned(),
            "person:b".to_owned(),
            "person:c".to_owned(),
        ]);

        // Two SelfUser holds satisfied by the same single user must succeed.
        let two_self = [self_hold("finance::self-1"), self_hold("finance::self-2")];
        let self_map = BTreeMap::from([
            ("finance::self-1", alice.clone()),
            ("finance::self-2", alice),
        ]);
        assert!(assign_holds(&two_self, &self_map));

        // Two Group holds with only one shared person must still fail.
        let two_group = [
            group_hold("finance::grp-1", ApproverCount::One),
            group_hold("finance::grp-2", ApproverCount::One),
        ];
        assert!(!assign_holds(
            &two_group,
            &BTreeMap::from([
                ("finance::grp-1", only_a.clone()),
                ("finance::grp-2", only_a.clone()),
            ])
        ));

        // Two-approver Group hold + one-approver Group hold require 3 distinct people.
        let two_and_one = [
            group_hold("finance::grp-1", ApproverCount::Two),
            group_hold("finance::grp-2", ApproverCount::One),
        ];
        assert!(!assign_holds(
            &two_and_one,
            &BTreeMap::from([
                ("finance::grp-1", a_or_b),
                ("finance::grp-2", only_a.clone()),
            ])
        ));
        assert!(assign_holds(
            &two_and_one,
            &BTreeMap::from([("finance::grp-1", abc), ("finance::grp-2", only_a)])
        ));
    }
}
