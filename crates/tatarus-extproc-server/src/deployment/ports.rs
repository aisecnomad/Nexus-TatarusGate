//! Gates 1 to 7 for one call on one route.
//!
//! The ports hold the trust the call began with, so a reload between two
//! gates cannot make a call half-decided under one Registry and half under
//! another. Every answer is the dependency's own: this module looks things
//! up, it does not decide.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_audit_ledger::ReceiptDecision;
use tatarus_canon::to_canonical_bytes;
use tatarus_core::{
    BackendName, EnforcementMode, OperationId, Reason, Refusal, ResourceUri, RouteId, Stage,
    ToolName, UnixMillis,
};
use tatarus_crypto::random::random_array;
use tatarus_dispatch_record::IntentFacts;
use tatarus_engine::{
    DispatchSeal, EngineAllowed, EngineCallRequest, NoOpAdvisor, OutageShare, derive_arg_zones,
};
use tatarus_envoy::{HeaderMutation, RouteAudiencePort};
use tatarus_extproc::FactsSlot;
use tatarus_mcp::{
    HeaderBindings, Request, SessionId, Upstream, VerifiedToolsCall, classify, forward_tools_call,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Call, EchoedTag, EngineAnswer, EngineReply, Port,
    PortFailure, Ports, RevocationView, RouteRules, Target, TargetKind, TokenAnswer, TokenFacts,
};
use tatarus_policy::{PolicyAction, Principal, Tool, VerifiedApprovals};
use tatarus_receipt_spool::Admission;
use tatarus_registry::{AgentEntry, BackendEntry, RouteEntry, ToolEntry};
use tatarus_revocation_state::revocation::{Kind, Selector};
use tatarus_schema::{Limits as SchemaLimits, compile};
use tatarus_token::{Confirmation, DelegationClaims};
use tatarus_token_service::{OAuthResourceServer, PeerBinding};
use tatarus_wal::statement::BundleVersions;

use super::response::{ContextCell, ResponseContext, RouteResponse};
use super::spool::{SpoolReceiptContext, SpoolRecordInput};
use super::{Shared, TrustState};
use crate::gateway::RequestSink;
use crate::peer::PresentedPeer;

/// Only the authenticated root session start can satisfy a session cutoff.
/// The current JWT profile does not carry that timestamp. Keep it unknown
/// in that case so a renewed token's issue time cannot lift a cutoff.
fn session_start(token: Option<&TokenFacts>) -> Option<u64> {
    token
        .and_then(|facts| facts.session_started_at)
        .and_then(|at| u64::try_from(at.0).ok())
}

/// The route and its backend, as the Registry had them when the call began.
#[derive(Debug, Clone)]
struct Resolved {
    route: RouteEntry,
    backend: BackendEntry,
}

/// The credential the caller presented, verified at gate 2.
#[derive(Debug, Clone)]
struct Verified {
    claims: DelegationClaims,
    agent: AgentEntry,
}

/// The ports of one call.
pub struct RoutePorts {
    shared: Arc<Shared>,
    trust: Arc<TrustState>,
    route: Option<Resolved>,
    peer: Option<PresentedPeer>,
    slot: FactsSlot,
    context: ContextCell,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    verified: Option<Verified>,
    /// The tool the Engine allowed, for the dispatch-time revocation and assurance checks.
    allowed_tool: Option<ToolName>,
    /// The MCP headers `forward_tools_call` wrote for the allowed call.
    upstream: Vec<(String, String)>,
}

impl std::fmt::Debug for RoutePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutePorts")
            .field("route", &self.route.as_ref().map(|r| r.route.id.clone()))
            .field("peer", &self.peer)
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl RoutePorts {
    pub(crate) fn begin(
        shared: Arc<Shared>,
        trust: Arc<TrustState>,
        route: RouteId,
        peer: Option<PresentedPeer>,
        slot: FactsSlot,
    ) -> (Self, RouteResponse) {
        let resolved = trust.registry.route(&route).and_then(|entry| {
            trust
                .registry
                .backend_by_name(&entry.backend)
                .map(|backend| Resolved {
                    route: entry.clone(),
                    backend: backend.clone(),
                })
        });
        let context: ContextCell = Arc::new(Mutex::new(None));
        let response = RouteResponse::new(shared.clone(), context.clone());
        (
            Self {
                shared,
                trust,
                route: resolved,
                peer,
                slot,
                context,
                headers: Vec::new(),
                body: Vec::new(),
                verified: None,
                allowed_tool: None,
                upstream: Vec::new(),
            },
            response,
        )
    }

    fn refuse(
        call: &Call<'_>,
        admitted: &Admitted<'_>,
        reason: Reason,
        stage: Stage,
    ) -> EngineReply<Vec<u8>> {
        EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer: EngineAnswer::Refuse(
                Refusal::new(reason, stage).with_trace(call.trace_id.clone()),
            ),
        }
    }

    fn refuse_with(admitted: &Admitted<'_>, refusal: Refusal) -> EngineReply<Vec<u8>> {
        EngineReply {
            tag: EchoedTag::from_wire(admitted.tag().wire()),
            answer: EngineAnswer::Refuse(refusal),
        }
    }

    /// The headers as the MCP classifier reads them; Envoy's pseudo-headers
    /// are not HTTP header names and are left out.
    fn header_map(&self) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in &self.headers {
            if name.starts_with(':') {
                continue;
            }
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(value),
            ) {
                map.append(name, value);
            }
        }
        map
    }

    /// The revocation selectors a call is checked against: the caller's
    /// workload and instance, the tree, the subject, the logical agent and
    /// the route's backend; `tool` once the Engine has named one.
    ///
    /// Selectors are emitted for every tenant scope the call belongs to: the
    /// deployment's trust domain as well as the RFC 1123 `Namespace` of the
    /// resolved backend and calling workload (`spiffe://<td>/ns/<ns>/...`), so
    /// namespace-scoped `tatarusctl kill --tenant <ns>` (including
    /// `Kind::Tenant`) and automated IdP user/session-cutoff revocations take
    /// effect immediately at Gates 2, 6, and 7 (`INV-08`).
    fn selectors(&self, token: Option<&TokenFacts>, tool: Option<&ToolName>) -> Vec<Selector> {
        let mut scopes = std::collections::BTreeSet::new();
        scopes.insert(self.shared.tenant().to_owned());
        if let Some(resolved) = &self.route {
            scopes.insert(resolved.backend.namespace.as_str().to_owned());
        }
        if let Some(verified) = &self.verified
            && let Some(ns) = spiffe_namespace(&verified.agent.spiffe_id)
        {
            scopes.insert(ns);
        }
        if let Some(peer) = &self.peer
            && let Some(ns) = spiffe_namespace(peer.spiffe_id())
        {
            scopes.insert(ns);
        }
        if let Some(authority) = &self.shared.releases
            && self
                .route
                .as_ref()
                .is_some_and(|resolved| authority.covers(&resolved.backend.name))
        {
            scopes.insert(authority.tenant_id().to_owned());
        }

        let mut selectors = Vec::new();
        for tenant in scopes {
            let selector = |kind: Kind, value: String| Selector {
                tenant: tenant.clone(),
                kind,
                value,
            };
            if let Some(peer) = &self.peer {
                selectors.push(selector(
                    Kind::Workload,
                    peer.spiffe_id().as_str().to_owned(),
                ));
                if let Some(pod) = peer.pod_uid() {
                    selectors.push(selector(Kind::Instance, pod.as_str().to_owned()));
                }
            }
            if let Some(token) = token {
                selectors.push(selector(Kind::Transaction, token.txn.as_str().to_owned()));
                selectors.push(selector(Kind::User, token.subject.to_string()));
            }
            if let Some(verified) = &self.verified {
                selectors.push(selector(
                    Kind::LogicalAgent,
                    verified.agent.name.as_str().to_owned(),
                ));
            }
            if let Some(resolved) = &self.route {
                selectors.push(selector(
                    Kind::Backend,
                    resolved.backend.name.as_str().to_owned(),
                ));
            }
            selectors.extend(tool_selector(
                &tenant,
                self.route.as_ref().map(|resolved| &resolved.backend.name),
                tool,
            ));
        }
        selectors
    }

    fn view(&self, token: Option<&TokenFacts>, tool: Option<&ToolName>) -> Port<RevocationView> {
        let selectors = self.selectors(token, tool);
        let tree_started = session_start(token);
        self.shared
            .with_replica(|replica| replica.view(&selectors, tree_started, Instant::now()))
            .map_err(|_| PortFailure::Unavailable)?
            .map_err(|_blocked| PortFailure::Unavailable)
    }

    fn resolved_route(&self, route: &RouteId) -> Option<&Resolved> {
        self.route.as_ref().filter(|r| r.route.id == *route)
    }

    // Both checks use the snapshot captured at admission. Never substitute
    // another route to the same audience or infer the tool from its scope.
    fn assured_route(
        &self,
        route: &RouteId,
        tool: &ToolName,
        now: UnixMillis,
    ) -> Option<&Resolved> {
        let resolved = self.resolved_route(route)?;
        if let Err(reason) = self.trust.registry.assure_tool_call(route, tool, now) {
            tracing::debug!(reason = reason.as_str(), "signed Registry assurance denied");
            return None;
        }
        Some(resolved)
    }

    fn tool_target(tool: &ToolEntry, audience: &ResourceUri) -> Target {
        Target {
            audience: Some(audience.clone()),
            kind: TargetKind::Tool,
            classes: tool.action_classes(),
            effect: tool.effect(),
        }
    }

    // Build policy input from the exact message the adapter will release.
    // Recheck it against the verified request, including header-bound values.
    fn forwarded_arguments(
        body: &[u8],
        id: &tatarus_mcp::RequestId,
        tool: &ToolName,
        arguments: &tatarus_canon::Object,
    ) -> Option<Vec<u8>> {
        let message = tatarus_canon::parse(body, &tatarus_canon::Limits::DEFAULT).ok()?;
        let params = message.get("params")?;
        let forwarded = params.get("arguments")?;
        if message.get("jsonrpc")?.as_str()? != "2.0"
            || message.get("method")?.as_str()? != "tools/call"
            || message.get("id")? != &id.to_value()
            || params.get("name")?.as_str()? != tool.as_str()
            || forwarded.as_object()? != arguments
        {
            return None;
        }
        Some(to_canonical_bytes(forwarded))
    }

    fn idempotency_digest(
        tool: &ToolEntry,
        verified: &VerifiedToolsCall,
    ) -> Option<tatarus_core::Sha256Digest> {
        let argument = tool.idempotency_key_argument.as_deref()?;
        let value = verified.call().arguments().get(argument)?;
        Some(tatarus_crypto::sha256(&to_canonical_bytes(value)))
    }

    #[allow(clippy::too_many_lines)]
    fn evaluate(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> EngineReply<Vec<u8>> {
        let trace = call.trace_id.clone();
        let Some(resolved) = self.resolved_route(&call.route).cloned() else {
            return Self::refuse(call, admitted, Reason::PolicyError, Stage::Authorize);
        };
        let Some(verified) = self.verified.clone() else {
            // Gate 2 never verified a credential: the pipeline would not
            // have come this far, so this is the adapter's own fault.
            return Self::refuse(call, admitted, Reason::PolicyError, Stage::Authorize);
        };
        let Some(peer) = self.peer.clone() else {
            return Self::refuse(call, admitted, Reason::PolicyError, Stage::Authorize);
        };

        // Gate 4, first half: one strict JSON-RPC `tools/call` whose
        // mirrored headers agree with its body.
        let headers = self.header_map();
        let classified = match classify(&headers, &self.body) {
            Ok(classified) => classified,
            Err(rejected) => return Self::refuse_with(admitted, rejected.refusal(Some(trace))),
        };
        let era = classified.era();
        let session: Option<SessionId> = classified.session().cloned();
        let Request::ToolsCall(tools_call) = classified.into_request() else {
            return Self::refuse(
                call,
                admitted,
                Reason::UnsupportedOperation,
                Stage::Validate,
            );
        };
        let Some(tool) = self
            .trust
            .registry
            .tool(&resolved.backend.name, tools_call.name())
            .cloned()
        else {
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        };
        let Some(input_schema) = tool.definition.get("inputSchema").cloned() else {
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        };
        let Ok(bindings) = HeaderBindings::from_input_schema(&input_schema) else {
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        };
        let verified_call = match tools_call.verify_headers(&headers, &bindings) {
            Ok(verified_call) => verified_call,
            Err(rejected) => return Self::refuse_with(admitted, rejected.refusal(Some(trace))),
        };
        let Ok(schema) = compile(&input_schema, &SchemaLimits::DEFAULT) else {
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        };
        let config = self.shared.config();
        let upstream = Upstream::new(
            verified_call.call().revision(),
            session.as_ref(),
            &config.implementation,
        );
        let Ok(forward) = forward_tools_call(&verified_call, &upstream) else {
            return Self::refuse(call, admitted, Reason::PolicyError, Stage::Validate);
        };
        let Some(raw_arguments) = Self::forwarded_arguments(
            forward.body(),
            verified_call.call().id(),
            &tool.name,
            verified_call.call().arguments(),
        ) else {
            return Self::refuse(call, admitted, Reason::PolicyError, Stage::Validate);
        };
        let (index, key) = self.shared.zones();
        let arg_zones = match derive_arg_zones(&raw_arguments, index, key) {
            Ok(zones) => zones,
            Err(reason) => return Self::refuse(call, admitted, reason, Stage::Validate),
        };
        let Ok(operation_bytes) = random_array::<16>() else {
            return Self::refuse(
                call,
                admitted,
                Reason::DependencyUnavailable,
                Stage::Authorize,
            );
        };
        let operation = OperationId::from_random(operation_bytes);
        let target = Self::tool_target(&tool, &resolved.backend.resource);
        if self
            .assured_route(&call.route, &tool.name, self.shared.now())
            .is_none()
        {
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        }
        // A direct tools/call contains no definition. Fetch it before
        // taking a budget reservation, recording intent or minting a token.
        let backend = &resolved.backend;
        let Ok(served) = self.shared.inventory.list(backend) else {
            tracing::warn!(backend = backend.name.as_str(), "MCP inventory unavailable");
            return Self::refuse(
                call,
                admitted,
                Reason::DependencyUnavailable,
                Stage::Validate,
            );
        };
        let now = self.shared.now();
        if !Arc::ptr_eq(&self.trust, &self.shared.trust()) {
            return Self::refuse(call, admitted, Reason::StaleBundle, Stage::Validate);
        }
        if now >= UnixMillis::from_secs(verified.claims.exp) {
            return Self::refuse(call, admitted, Reason::InvalidToken, Stage::Validate);
        }
        let pins = self
            .trust
            .registry
            .check_tools_list_at(&backend.name, &served, now);
        if !pins
            .served()
            .iter()
            .any(|entry| entry.name.as_ref() == Some(&tool.name) && entry.verdict.is_visible())
            || self.assured_route(&call.route, &tool.name, now).is_none()
        {
            tracing::warn!(
                backend = backend.name.as_str(),
                tool = tool.name.as_str(),
                "MCP tool missing, changed or quarantined"
            );
            return Self::refuse(call, admitted, Reason::ToolUnavailable, Stage::Validate);
        }

        let Ok(receipt_spool) = self.shared.receipt_spool() else {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(1),
            );
        };
        let Ok(relationship) = self.shared.relationship() else {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(1),
            );
        };
        if let Some(gate) = relationship
            && let Err(refusal) = gate.check(&super::relationship::RelationshipCheckInput {
                route: &call.route,
                backend: &resolved.backend.name,
                subject: &verified.claims.sub,
                task_id_raw: verified.claims.txn.as_str(),
                arguments: verified_call.call().arguments(),
                tool_effect: tool.effect(),
                trace_id: &call.trace_id,
                now,
            })
        {
            if let Some(spool) = &receipt_spool {
                let policy_bundle_version = self
                    .shared
                    .with_engine(|engine| engine.policy_store().floor_version().0)
                    .unwrap_or(0);
                if let Err(fault) = spool.record(&SpoolRecordInput {
                    timestamp: now,
                    trace_id: &call.trace_id,
                    txn: &verified.claims.txn,
                    sub: &verified.claims.sub,
                    actor: &verified.agent.spiffe_id,
                    backend: Some(&resolved.backend.name),
                    tool: Some(&tool.name),
                    tool_pin: Some(tool.pin.digest),
                    raw_arguments: &raw_arguments,
                    policy_bundle_version,
                    decision: ReceiptDecision::Deny,
                    refusal_reason: Some(refusal.reason),
                    operation_id: None,
                    dispatch_outcome: None,
                }) {
                    tracing::error!(%fault, "relationship denial was not recorded");
                }
            }
            return Self::refuse_with(admitted, refusal);
        }
        if let Some(spool) = &receipt_spool
            && let Admission::Refuse { retry_after_secs } = spool.admit_for_dispatch()
        {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(retry_after_secs),
            );
        }

        let Ok(advisor) = self.shared.advisor() else {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(1),
            );
        };
        let has_advisor = advisor.is_some();
        let approval = self.shared.authority.take_write(
            &verified.claims,
            &verified.agent.spiffe_id,
            &backend.name,
            forward.body(),
            &self.trust.registry,
            now,
        );
        let request = EngineCallRequest {
            tenant_id: self.shared.tenant(),
            trace_id: &call.trace_id,
            txn: &verified.claims.txn,
            principal: Principal {
                id: verified.agent.spiffe_id.clone(),
                entry: verified.agent.name.clone(),
                trust_tier: verified.agent.trust_tier(),
                autonomy_level: verified.agent.autonomy_level(),
            },
            action: PolicyAction::ToolsCall,
            tool: Tool {
                namespace: resolved.backend.namespace.clone(),
                backend: resolved.backend.name.clone(),
                name: tool.name.clone(),
                classes: tool.action_classes(),
                effect: tool.effect(),
                server_trust_tier: resolved.backend.trust_tier(),
                agentic: resolved.backend.agentic(),
            },
            schema: &schema,
            raw_arguments_json: &raw_arguments,
            arg_zones,
            sub: verified.claims.sub.clone(),
            pod: peer.pod_uid().cloned(),
            scope: verified.claims.scope.names().cloned().collect(),
            // Consult the configured fail-closed taint source using only the
            // cryptographically verified agent namespace and tree (`INV-10`).
            // Without a live taint source (Release 1a default), or on any
            // missing/stale/pending/poisoned state, this returns `Unknown`.
            tree_taint: self.shared.taint_view(
                verified.agent.spiffe_id.namespace(),
                &verified.claims.txn,
                now,
            ),
            registry: self.trust.registry.clone(),
            request_payload: forward.body(),
            task_grant: self.shared.authority.grant(
                &verified.claims,
                &verified.agent.spiffe_id,
                &self.trust.registry,
                now,
            ),
            mode: EnforcementMode::Gateway,
            // A supplied proof is still unverified until the Token Service
            // checks the actor's signature and atomically spends its nonce.
            high_assurance: false,
            hops_left: verified.claims.hops_left,
            key_custody: self.trust.roots.custody(),
            approved_rules: approval
                .as_ref()
                .map_or_else(VerifiedApprovals::none, |a| a.rules.clone()),
            estimated_budget_units: config.estimated_units,
            outage_share: OutageShare::CONNECTED,
            consult_advisor: has_advisor,
            operation_id: operation.clone(),
            target,
            hold_ticket_id: None,
        };
        let eval_result = if let Some(mut opa) = advisor {
            self.shared.with_engine(|engine| {
                let version = engine.policy_store().floor_version().0;
                (engine.evaluate_call(&request, &mut opa, now), version)
            })
        } else {
            self.shared.with_engine(|engine| {
                let version = engine.policy_store().floor_version().0;
                (
                    engine.evaluate_call(&request, &mut NoOpAdvisor, now),
                    version,
                )
            })
        };
        let Ok((output, policy_bundle_version)) = eval_result else {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(1),
            );
        };
        if let Some(sink) = self.shared.span_sink()
            && let Ok((span_ctx, origin)) = tatarus_trace::SpanContext::accept(&[], &[])
        {
            let span = tatarus_trace::Span::new(
                span_ctx,
                tatarus_trace::SpanName::GatewayRequest,
                tatarus_trace::SpanKind::Server,
                now,
                self.shared.now(),
            )
            .with_attributes(tatarus_trace::Attributes {
                trace_origin: Some(origin),
                ..tatarus_trace::Attributes::default()
            });
            sink.record(span);
        }
        let reply = output.into_pep_reply(EchoedTag::from_wire(admitted.tag().wire()));
        let allowed: Allowed<EngineAllowed> = match reply.answer {
            EngineAnswer::Allow(allowed) => allowed,
            EngineAnswer::Refuse(refusal) => {
                if let Some(spool) = &receipt_spool
                    && let Err(fault) = spool.record(&SpoolRecordInput {
                        timestamp: self.shared.now(),
                        trace_id: &call.trace_id,
                        txn: &verified.claims.txn,
                        sub: &verified.claims.sub,
                        actor: &verified.agent.spiffe_id,
                        backend: Some(&resolved.backend.name),
                        tool: Some(&tool.name),
                        tool_pin: Some(tool.pin.digest),
                        raw_arguments: &raw_arguments,
                        policy_bundle_version,
                        decision: ReceiptDecision::Deny,
                        refusal_reason: Some(refusal.reason),
                        operation_id: None,
                        dispatch_outcome: None,
                    })
                {
                    tracing::error!(%fault, "policy denial was not recorded");
                }
                return Self::refuse_with(admitted, refusal);
            }
            EngineAnswer::Pause(pending) => {
                if let Some(spool) = &receipt_spool
                    && let Err(fault) = spool.record(&SpoolRecordInput {
                        timestamp: self.shared.now(),
                        trace_id: &call.trace_id,
                        txn: &verified.claims.txn,
                        sub: &verified.claims.sub,
                        actor: &verified.agent.spiffe_id,
                        backend: Some(&resolved.backend.name),
                        tool: Some(&tool.name),
                        tool_pin: Some(tool.pin.digest),
                        raw_arguments: &raw_arguments,
                        policy_bundle_version,
                        decision: ReceiptDecision::RequireApproval,
                        refusal_reason: None,
                        operation_id: None,
                        dispatch_outcome: None,
                    })
                {
                    tracing::error!(%fault, "approval hold was not recorded");
                }
                return EngineReply {
                    tag: reply.tag,
                    answer: EngineAnswer::Pause(pending),
                };
            }
        };

        // The permit must cover the input it was evaluated on; a permit
        // that does not is the Engine contradicting itself, and the call
        // is refused rather than forwarded on it.
        //
        // Every refusal from here to the deposit happens before an intent
        // is written or a credential minted, so nothing has left the
        // enforcement point: the operation closes as `NotSent`, whether the
        // cause was a contradiction or an unavailable dependency. `Rejected`
        // is the backend's refusal, and the backend never saw this call.
        let rejected = |this: &Self, reason: Reason| {
            let _released = this.shared.with_engine(|engine| {
                engine.close_operation(&operation, tatarus_core::Outcome::NotSent, None)
            });
            Self::refuse(call, admitted, reason, Stage::Authorize)
        };
        if allowed.operation != operation
            || allowed.target != request.target
            || !allowed.payload.covers(&request)
            || (tool.effect().is_write() && approval.is_none())
            || approval
                .as_ref()
                .is_some_and(|a| !a.matches_policy(allowed.policy_version))
            || allowed.payload.request_digest() != allowed.request_digest
            || allowed.payload.registry_version() != allowed.registry_version
            || allowed.payload.policy_version() != allowed.policy_version
        {
            return rejected(self, Reason::PolicyError);
        }
        // Checked here, before the intent is written or a credential
        // minted, by the rule the server applies when it sets them.
        let Some(upstream_headers) = upstream_headers(forward.headers()) else {
            return rejected(self, Reason::PolicyError);
        };
        let Some(versions) = allowed
            .payload
            .policy_bundle_versions()
            .and_then(|versions| BundleVersions::new(versions).ok())
        else {
            return rejected(self, Reason::PolicyError);
        };
        let Ok(revocation_seq) = self.shared.with_replica(|replica| replica.head().sequence) else {
            return rejected(self, Reason::DependencyUnavailable);
        };
        let task_grant = match allowed.payload.task_grant_digest() {
            Some(digest) => {
                let Some(grant) = request.task_grant.as_ref().filter(|g| g.digest() == digest)
                else {
                    return rejected(self, Reason::PolicyError);
                };
                Some(Box::new(grant.record().clone()))
            }
            None => None,
        };
        // A registered restriction can expire before the approved task.
        // The Token Service also caps the credential at this intent deadline.
        let timeout = now.plus(config.message_timeout);
        let call_deadline = allowed
            .payload
            .grant_deadline()
            .map_or(timeout, |limit| limit.min(timeout));
        let call_deadline = approval
            .as_ref()
            .map_or(call_deadline, |a| a.expires_at().min(call_deadline));
        let seal = DispatchSeal {
            expires_at: call_deadline,
            approval_digest: approval.as_ref().map(|a| a.h),
            expected_preview_digest: approval.as_ref().map(|a| a.preview),
        };
        // A reload can replace the policy store after evaluation. Redeem under
        // the current store lock and only pass the sealed bytes to the PEP.
        let dispatch = match self.shared.with_engine(|engine| {
            allowed
                .payload
                .into_authorized_dispatch(engine.policy_store(), seal, self.shared.now())
        }) {
            Ok(Ok(dispatch)) => dispatch,
            Ok(Err(_)) => return rejected(self, Reason::PolicyError),
            Err(_) => return rejected(self, Reason::DependencyUnavailable),
        };
        let Ok(body) = dispatch.consume_for_send(self.shared.now(), |bytes, _| bytes.to_vec())
        else {
            return rejected(self, Reason::PolicyError);
        };
        let facts = IntentFacts {
            txn: verified.claims.txn.clone(),
            sub: verified.claims.sub.clone(),
            actor: verified.agent.spiffe_id.clone(),
            backend: resolved.backend.name.clone(),
            tool: tool.name.clone(),
            target: resolved.backend.resource.clone(),
            idempotency_key_digest: Self::idempotency_digest(&tool, &verified_call),
            tool_pin: tool.pin.digest,
            registry_version: self.trust.registry.version(),
            policy_bundle_versions: versions,
            revocation_seq,
            call_deadline,
            task_grant,
            approval_h: approval.as_ref().map(|a| a.h),
        };
        let deposit = match approval {
            Some(approval) => self.slot.put_approved(
                operation.clone(),
                facts,
                &request.target,
                &body,
                approval.proof,
            ),
            None => self
                .slot
                .put_bound(operation.clone(), facts, &request.target, &body),
        };
        if deposit.is_err() {
            return rejected(self, Reason::PolicyError);
        }
        if let Some(spool) = &receipt_spool
            && let Err(fault) = spool.track_pending(
                operation.clone(),
                SpoolReceiptContext {
                    trace_id: call.trace_id.clone(),
                    txn: verified.claims.txn.clone(),
                    sub: verified.claims.sub.clone(),
                    actor: verified.agent.spiffe_id.clone(),
                    backend: resolved.backend.name.clone(),
                    tool: tool.name.clone(),
                    tool_pin: tool.pin.digest,
                    raw_arguments,
                    policy_bundle_version,
                },
            )
        {
            tracing::error!(%fault, %operation, "allowed call was not tracked for settlement");
            return rejected(self, Reason::DependencyUnavailable);
        }
        if let Some(authority) = &self.shared.releases
            && authority.covers(&resolved.backend.name)
            && let Err(fault) = authority.authorize_call(
                super::release::ReleaseGrant {
                    operation: operation.clone(),
                    subject: verified.claims.sub.clone(),
                    backend: resolved.backend.name.clone(),
                    request_digest: allowed.request_digest,
                },
                super::release::ReleaseScope {
                    selectors: self.selectors(admitted.token(), Some(&tool.name)),
                    tree_started: session_start(admitted.token()),
                },
            )
        {
            if let Some(spool) = &receipt_spool {
                spool.discard_pending(&operation);
            }
            tracing::error!(%fault, %operation, "vault release grant was not issued");
            return rejected(self, super::release::admission_reason(fault));
        }
        let context = ResponseContext {
            write: tool.effect().is_write(),
            request_id: verified_call.call().id().clone(),
            era,
            operation: operation.clone(),
        };
        match self.context.lock() {
            Ok(mut guard) => *guard = Some(context),
            Err(poisoned) => *poisoned.into_inner() = Some(context),
        }
        self.allowed_tool = Some(tool.name.clone());
        self.upstream = upstream_headers;
        EngineReply {
            tag: reply.tag,
            answer: EngineAnswer::Allow(Allowed {
                operation: allowed.operation,
                target: allowed.target,
                request_digest: allowed.request_digest,
                registry_version: allowed.registry_version,
                policy_version: allowed.policy_version,
                payload: body,
            }),
        }
    }
}

impl RequestSink for RoutePorts {
    fn request_arrived(&mut self, headers: &[(String, Vec<u8>)], body: &[u8]) {
        self.headers = headers.to_vec();
        self.body = body.to_vec();
    }

    /// The protocol revision, the session and, for a modern call, the
    /// method, name and mirrored parameters: written from the verified
    /// call, because the edge stripped the caller's own.
    fn upstream_headers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.upstream)
    }
}

/// `headers` as the server sets them on the forwarded request, or `None`
/// when one is not text, or is a header the server does not write
/// ([`HeaderMutation::set_header`]'s rule, applied to a scratch mutation).
fn upstream_headers(headers: &HeaderMap) -> Option<Vec<(String, String)>> {
    let mut scratch = HeaderMutation::strip_untrusted();
    headers
        .iter()
        .map(|(name, value)| {
            let value = value.to_str().ok()?;
            scratch
                .set_header(name.as_str(), value)
                .then(|| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect()
}

impl Ports<Vec<u8>> for RoutePorts {
    /// Gate 2. The credential must be the Token Service's, issued to the
    /// presenting workload's own Registry entry, bound to the certificate
    /// Envoy forwarded and to its pod. A caller the Registry does not know,
    /// or one whose certificate names no pod, presents nothing that can be
    /// verified.
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer> {
        let Some(token) = call.token.as_ref() else {
            return Ok(TokenAnswer::Invalid);
        };
        let Some(peer) = &self.peer else {
            return Ok(TokenAnswer::Invalid);
        };
        let Some(pod) = peer.pod_uid() else {
            return Ok(TokenAnswer::Invalid);
        };
        let Some(agent) = self
            .trust
            .registry
            .agent_by_spiffe_id(peer.spiffe_id())
            .cloned()
        else {
            return Ok(TokenAnswer::Invalid);
        };
        let config = self.shared.config();
        let server = OAuthResourceServer::new(
            agent.resource.clone(),
            config.issuer.clone(),
            config.token_service.clone(),
        )
        .with_resource_spiffe(agent.spiffe_id.clone());
        let binding = PeerBinding {
            spiffe_id: peer.spiffe_id(),
            pod_uid: pod,
            cnf: Confirmation::SvidThumbprint(*peer.thumbprint()),
        };
        match server.verify_access_token(
            Some(token.expose()),
            &self.trust.working_certificates,
            &self.trust.roots,
            &binding,
            None,
            self.shared.now(),
        ) {
            Ok(verified) => {
                let claims = verified.into_claims();
                let facts = TokenFacts::new(claims.txn.clone(), claims.sub.clone())
                    .with_actor(peer.spiffe_id().clone());
                self.verified = Some(Verified { claims, agent });
                Ok(TokenAnswer::Valid(facts))
            }
            Err(error) => {
                tracing::debug!(error = %error, "credential refused at gate 2");
                Ok(TokenAnswer::Invalid)
            }
        }
    }

    fn revocation(&mut self, _call: &Call<'_>, token: Option<&TokenFacts>) -> Port<RevocationView> {
        self.view(token, None)
    }

    fn admit(&mut self, call: &Call<'_>, _token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        let rate = self
            .route
            .as_ref()
            .and_then(|resolved| resolved.route.rate_per_minute);
        let now = self.shared.now();
        let reserved = self
            .shared
            .with_limiter(|limiter| limiter.reserve(&call.route, rate, now))
            .map_err(|_| PortFailure::Unavailable)?;
        Ok(match reserved {
            Ok(reservation) => AdmissionAnswer::Admitted(reservation),
            Err(limited) => AdmissionAnswer::RateLimited {
                retry_after_secs: Some(limited.retry_after_secs),
            },
        })
    }

    fn route_rules(&mut self, call: &Call<'_>) -> Port<RouteRules> {
        Ok(if self.resolved_route(&call.route).is_some() {
            RouteRules::Pass
        } else {
            RouteRules::Fail
        })
    }

    fn engine(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<Vec<u8>>> {
        Ok(self.evaluate(call, admitted))
    }

    fn revocation_at_dispatch(
        &mut self,
        _call: &Call<'_>,
        token: Option<&TokenFacts>,
        _operation: &OperationId,
        _target: &Target,
    ) -> Port<RevocationView> {
        let tool = self.allowed_tool.clone();
        self.view(token, tool.as_ref())
    }
}

impl RouteAudiencePort for RoutePorts {
    fn route_audience(&mut self, route: &RouteId) -> Option<ResourceUri> {
        // Last Registry lookup after policy and revocation, before intent.
        // A review or undo attestation may have expired during evaluation.
        let resolved = self.assured_route(route, self.allowed_tool.as_ref()?, self.shared.now())?;
        Some(resolved.backend.resource.clone())
    }
}

/// The selector a call to `tool` is checked against, once the Engine has
/// named the tool.
///
/// A tool is killed on its backend, as `<backend>/<tool>`: the form the
/// authority admits and the Token Service reads. The list is matched by exact
/// text, so a selector spelled any other way here would let a killed tool
/// through. A tool is only ever named on a resolved route; without one there
/// is no backend to name it on and the route's own refusal stands.
fn tool_selector(
    tenant: &str,
    backend: Option<&BackendName>,
    tool: Option<&ToolName>,
) -> Option<Selector> {
    Some(Selector::tool(tenant, backend?, tool?))
}

fn spiffe_namespace(id: &tatarus_core::SpiffeId) -> Option<String> {
    let path = id.path();
    let rest = path.strip_prefix("/ns/")?;
    let (candidate, _) = rest.split_once('/').unwrap_or((rest, ""));
    tatarus_core::Namespace::parse(candidate)
        .ok()
        .map(|ns| ns.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One kill, written once by an operator, must stop the tool at the
    /// enforcement point and at the Token Service. Both read the entry the
    /// authority admitted, so the selector built here has to be that entry's.
    #[test]
    fn a_tool_kill_the_authority_admits_is_the_one_a_call_is_checked_against() {
        use tatarus_revocation_state::revocation::{Authority, Block, Kill, Operation, Replica};
        use tatarus_revocation_state::signing_key_from_seed;

        let backend = BackendName::parse("payments-mcp").unwrap();
        let tool = ToolName::parse("refund.create").unwrap();
        let other = ToolName::parse("refund.read").unwrap();
        let checked = tool_selector("finance", Some(&backend), Some(&tool)).unwrap();
        assert_eq!(checked.value, "payments-mcp/refund.create");
        assert_eq!(tool_selector("finance", None, Some(&tool)), None);
        assert_eq!(tool_selector("finance", Some(&backend), None), None);

        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("kills");
        Authority::initialize(&journal).unwrap();
        let entry = || signing_key_from_seed(&[47; 32]).unwrap();
        let freshness = || signing_key_from_seed(&[83; 32]).unwrap();
        let mut authority = Authority::open(&journal, "cluster-a", entry(), freshness()).unwrap();
        // What `tatarusctl kill --kind tool --value payments-mcp/refund.create` commits.
        let record = authority
            .kill(Kill::operator(
                Selector {
                    tenant: "finance".into(),
                    kind: Kind::Tool,
                    value: "payments-mcp/refund.create".into(),
                },
                "operator-1",
                "drill",
            ))
            .unwrap();
        let mut replica =
            Replica::new("cluster-a", entry().public_key(), freshness().public_key()).unwrap();
        replica.apply_entry(&record).unwrap();
        let time = 1_796_309_511_000;
        let now = Instant::now();
        replica
            .apply_heartbeat(&authority.heartbeat(time).unwrap(), time, now)
            .unwrap();

        assert_eq!(
            replica.check(std::slice::from_ref(&checked), Operation::ReadOnly, now),
            Err(Block::Revoked)
        );
        let spared = tool_selector("finance", Some(&backend), Some(&other)).unwrap();
        assert!(
            replica
                .check(std::slice::from_ref(&spared), Operation::ReadOnly, now)
                .is_ok(),
            "another tool on the backend is not killed"
        );
    }

    #[test]
    fn the_request_to_be_sent_supplies_the_arguments_for_policy() {
        let wire = br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"get_record","arguments":{"record_id":"inv-1"}}}"#;
        let id = tatarus_mcp::RequestId::number(1).unwrap();
        let tool = ToolName::parse("get_record").unwrap();
        let approved = br#"{"record_id":"inv-1"}"#;
        let arguments = tatarus_canon::parse(approved, &tatarus_canon::Limits::DEFAULT).unwrap();
        let check = |body: &[u8]| {
            RoutePorts::forwarded_arguments(body, &id, &tool, arguments.as_object().unwrap())
        };
        assert_eq!(check(wire).as_deref(), Some(approved.as_slice()));
        for (old, new) in [
            ("inv-1", "inv-2"),
            ("get_record", "other"),
            ("tools/call", "tools/list"),
            ("1,", "2,"),
        ] {
            let changed = std::str::from_utf8(wire).unwrap().replace(old, new);
            assert!(check(changed.as_bytes()).is_none(), "{old}");
        }
    }

    fn map(pairs: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_bytes(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn the_forwarded_mcp_headers_are_taken_as_text() {
        let taken = upstream_headers(&map(&[
            ("content-type", b"application/json"),
            ("mcp-protocol-version", b"2025-11-25"),
            ("mcp-session-id", b"sess-0001"),
        ]));
        assert_eq!(
            taken,
            Some(vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("mcp-protocol-version".to_owned(), "2025-11-25".to_owned()),
                ("mcp-session-id".to_owned(), "sess-0001".to_owned()),
            ])
        );
        assert_eq!(upstream_headers(&HeaderMap::new()), Some(Vec::new()));
    }

    #[test]
    fn a_header_the_server_does_not_write_refuses_them_all() {
        assert_eq!(
            upstream_headers(&map(&[
                ("mcp-session-id", b"sess-0001"),
                ("authorization", b"Bearer t"),
            ])),
            None,
            "the credential is the exchange's to set"
        );
        assert_eq!(
            upstream_headers(&map(&[("mcp-session-id", b"caf\xc3\xa9")])),
            None,
            "a value that is not ASCII text"
        );
    }
}
