//! Gates 1 to 7 for one call on one route.
//!
//! The ports hold the trust the call began with, so a reload between two
//! gates cannot make a call half-decided under one Registry and half under
//! another. Every answer is the dependency's own: this module looks things
//! up, it does not decide.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_canon::to_canonical_bytes;
use tatarus_core::{
    EnforcementMode, Namespace, OperationId, Reason, Refusal, ResourceUri, RouteId, Stage,
    TaintView, ToolName, UnixMillis,
};
use tatarus_crypto::random::random_array;
use tatarus_dispatch_record::IntentFacts;
use tatarus_engine::{
    EngineAllowed, EngineCallRequest, NoOpAdvisor, OutageShare, derive_arg_zones,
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
use tatarus_policy::{DecisionInput, Permit, PolicyAction, Principal, Tool, VerifiedApprovals};
use tatarus_registry::{AgentEntry, BackendEntry, RouteEntry, ToolEntry};
use tatarus_revocation_state::revocation::{Kind, Selector};
use tatarus_schema::{Limits as SchemaLimits, compile};
use tatarus_token::{Confirmation, DelegationClaims};
use tatarus_token_service::{OAuthResourceServer, PeerBinding};
use tatarus_wal::statement::BundleVersions;

use super::response::{ContextCell, ResponseContext, RouteResponse};
use super::{Shared, TrustState};
use crate::gateway::RequestSink;
use crate::peer::PresentedPeer;

/// The owner of the platform floor in a bundle-version map.
const PLATFORM: &str = "platform";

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
    fn selectors(&self, token: Option<&TokenFacts>, tool: Option<&ToolName>) -> Vec<Selector> {
        let tenant = self.shared.tenant().to_owned();
        let selector = |kind: Kind, value: String| Selector {
            tenant: tenant.clone(),
            kind,
            value,
        };
        let mut selectors = Vec::new();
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
        if let Some(tool) = tool {
            selectors.push(selector(Kind::Tool, tool.as_str().to_owned()));
        }
        selectors
    }

    fn view(&self, token: Option<&TokenFacts>, tool: Option<&ToolName>) -> Port<RevocationView> {
        let selectors = self.selectors(token, tool);
        let tree_started = token
            .and_then(|facts| facts.session_started_at)
            .and_then(|at| u64::try_from(at.0).ok());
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

    fn tool_target(tool: &ToolEntry) -> Target {
        Target {
            kind: TargetKind::Tool,
            classes: tool.action_classes(),
            effect: tool.effect(),
        }
    }

    // Use the versions carried by the actual permit. Reading the policy
    // store again could attribute an older decision to a newer bundle.
    fn bundle_versions(permit: &Permit) -> Option<BundleVersions> {
        let platform = Namespace::parse(PLATFORM).ok()?;
        let mut versions = BTreeMap::from([(platform, permit.floor_version().0)]);
        for (team, version) in permit.team_versions() {
            if versions.insert(team.clone(), version.0).is_some() {
                return None;
            }
        }
        BundleVersions::new(versions).ok()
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

    // Permit::covers binds the permit to the Engine's input. Also bind
    // that input to the verified call, including its exact signed resource.
    fn decision_matches(request: &EngineCallRequest<'_>, decision: &DecisionInput) -> bool {
        let context = &decision.context;
        decision.principal == request.principal
            && decision.action == request.action
            && decision.resource == request.tool
            && context.sub == request.sub
            && context.scope == request.scope
            && context.tree == request.tree_taint
            && context.arg_zones == request.arg_zones
            && context.record_in_task_scope == request.record_in_task_scope
            && context.mode == request.mode
            && context.high_assurance == request.high_assurance
            && context.hops_left == request.hops_left
            && context.key_custody == request.key_custody
            && context.approved_rules == request.approved_rules
            && tatarus_canon::parse(request.raw_arguments_json, &tatarus_canon::Limits::DEFAULT)
                .is_ok_and(|value| {
                    tatarus_schema::project(request.schema, &value)
                        .is_ok_and(|projected| projected.into_json() == context.input)
                })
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
        let target = Self::tool_target(&tool);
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

        let Ok(advisor) = self.shared.advisor() else {
            return Self::refuse_with(
                admitted,
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(call.trace_id.clone())
                    .with_retry_after_secs(1),
            );
        };
        let has_advisor = advisor.is_some();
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
            // No taint evidence reaches a Release 1a gateway: the tree is
            // evaluated as fully tainted.
            tree_taint: TaintView::Unknown,
            record_in_task_scope: false,
            mode: EnforcementMode::Gateway,
            // ADR 0029's backend commitment is independent of the agent's
            // request-bound proof. This pilot has no such proof.
            high_assurance: false,
            hops_left: verified.claims.hops_left,
            key_custody: self.trust.roots.custody(),
            // No Approval Verifier: no rule is approved.
            approved_rules: VerifiedApprovals::none(),
            estimated_budget_units: config.estimated_units,
            outage_share: OutageShare::CONNECTED,
            consult_advisor: has_advisor,
            operation_id: operation.clone(),
            target,
            hold_ticket_id: None,
        };
        let eval_result = if let Some(mut opa) = advisor {
            self.shared
                .with_engine(|engine| engine.evaluate_call(&request, &mut opa, now))
        } else {
            self.shared
                .with_engine(|engine| engine.evaluate_call(&request, &mut NoOpAdvisor, now))
        };
        let Ok(output) = eval_result else {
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
            EngineAnswer::Refuse(refusal) => return Self::refuse_with(admitted, refusal),
            EngineAnswer::Pause(pending) => {
                return EngineReply {
                    tag: reply.tag,
                    answer: EngineAnswer::Pause(pending),
                };
            }
        };

        // The permit must cover the input it was evaluated on; a permit
        // that does not is the Engine contradicting itself, and the call
        // is refused rather than forwarded on it.
        let rejected = |this: &Self, reason: Reason| {
            let _released = this.shared.with_engine(|engine| {
                engine.close_operation(&operation, tatarus_core::Outcome::Rejected, None)
            });
            Self::refuse(call, admitted, reason, Stage::Authorize)
        };
        let permit = &allowed.payload.permit;
        if allowed.operation != operation
            || allowed.payload.operation != operation
            || allowed.target != request.target
            || allowed.payload.target != request.target
            || permit.principal() != &request.principal.id
            || permit.action() != request.action
            || permit.backend() != &request.tool.backend
            || permit.tool() != &request.tool.name
            || !Self::decision_matches(&request, &allowed.payload.decision_input)
            || !permit.covers(&allowed.payload.decision_input)
        {
            return rejected(self, Reason::PolicyError);
        }
        // Checked here, before the intent is written or a credential
        // minted, by the rule the server applies when it sets them.
        let Some(upstream_headers) = upstream_headers(forward.headers()) else {
            return rejected(self, Reason::PolicyError);
        };
        let Some(versions) = Self::bundle_versions(permit) else {
            return rejected(self, Reason::PolicyError);
        };
        let Ok(revocation_seq) = self.shared.with_replica(|replica| replica.head().sequence) else {
            return rejected(self, Reason::DependencyUnavailable);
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
            call_deadline: now.plus(config.message_timeout),
            approval_h: verified.claims.approval,
        };
        if self
            .slot
            .put_bound(operation.clone(), facts, &request.target, forward.body())
            .is_err()
        {
            return rejected(self, Reason::PolicyError);
        }
        let context = ResponseContext {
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
        let (_headers, body) = forward.into_parts();
        EngineReply {
            tag: reply.tag,
            answer: EngineAnswer::Allow(Allowed {
                operation: allowed.operation,
                target: allowed.target,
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
        );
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

#[cfg(test)]
mod tests {
    use super::*;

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
