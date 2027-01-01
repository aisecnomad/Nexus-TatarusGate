//! Gates 1 to 7 for one call on one route.
//!
//! The ports hold the trust the call began with, so a reload between two
//! gates cannot make a call half-decided under one Registry and half under
//! another. Every answer is the dependency's own: this module looks things
//! up, it does not decide.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_advisor_opa::OpaAdvisor;
use tatarus_audit_ledger::ReceiptDecision;
use tatarus_canon::{Object, Value, to_canonical_bytes};
use tatarus_core::{
    BackendName, EnforcementMode, OperationId, Reason, Refusal, ResourceUri, RouteId, Sha256Digest,
    Stage, ToolName, TraceId, UnixMillis,
};
use tatarus_crypto::random::random_array;
use tatarus_dispatch_record::IntentFacts;
use tatarus_engine::{
    DispatchSeal, EngineAllowed, EngineCallRequest, NoOpAdvisor, OutageShare, PolicyAdvisorPort,
    derive_arg_zones,
};
use tatarus_envoy::{HeaderMutation, RouteAudiencePort};
use tatarus_extproc::FactsSlot;
use tatarus_mcp::{
    Era, ForwardRequest, HeaderBindings, HttpReply, InitializeRequest, Request, SessionId,
    ToolsListRequest, Upstream, VerifiedToolsCall, accepted_reply, classify, discover_reply,
    filter_tools_list, forward_tools_call, initialize_reply, ping_reply, refusal_reply,
    session_not_found_reply,
};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Allowed, Call, EchoedTag, EngineAnswer, EngineReply, Freshness,
    Port, PortFailure, Ports, Reservation, RevocationView, RouteRules, Target, TargetKind,
    TokenAnswer, TokenFacts,
};
use tatarus_policy::{
    CallContext, Decision, DecisionInput, GrantContext, PolicyAction, PolicyStore, Principal, Tool,
    VerifiedApprovals, evaluate,
};
use tatarus_receipt_spool::Admission;
use tatarus_registry::{AgentEntry, BackendEntry, RouteEntry, ToolEntry};
use tatarus_revocation_state::revocation::{Kind, Selector};
use tatarus_schema::{CompiledSchema, Limits as SchemaLimits, compile};
use tatarus_token::{Confirmation, DelegationClaims};
use tatarus_token_service::{OAuthResourceServer, PeerBinding};
use tatarus_wal::statement::BundleVersions;

use super::authority::ApprovedWrite;
use super::response::{ContextCell, ResponseContext, RouteResponse};
use super::session::SessionBinding;
use super::shares::CallerShare;
use super::spool::{ReceiptSpoolGate, SpoolReceiptContext, SpoolRecordInput};
use super::{Shared, TrustState};
use crate::gateway::{LocalAnswer, RequestSink};
use crate::peer::PresentedPeer;

/// Release 1a has no partition mode (ADR 0036). Never grant the reusable
/// PEP's stale-read exception, even if a future token proves a live tree.
/// Preserve a positive kill so the caller still gets the revocation reason.
fn release_view(view: RevocationView) -> Port<RevocationView> {
    if view.listed || matches!(view.freshness, Freshness::Fresh | Freshness::Warning) {
        Ok(view)
    } else {
        Err(PortFailure::Unavailable)
    }
}

/// A staged approval cannot widen the write profile served by the gateway.
/// Refuse before the dispatch intent even if the token exchange would refuse too.
fn check_write_scope(target: &Target) -> Result<(), Reason> {
    if target.effect.is_write() && target.classes.is_high_impact() {
        return Err(Reason::PolicyDenied);
    }
    Ok(())
}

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

/// Keep the exact policy snapshot that selected these tools until release.
struct PendingList {
    tools: BTreeSet<ToolName>,
    policy: Arc<PolicyStore>,
    token: TokenFacts,
    publication: Option<Box<super::publication::Observation>>,
}

/// Gate 4 owns the one verified request and its exact upstream representation.
/// Policy, receipts and dispatch all read the same arguments.
struct PreparedCall {
    resolved: Resolved,
    verified: Verified,
    peer: PresentedPeer,
    era: Era,
    tool: ToolEntry,
    verified_call: VerifiedToolsCall,
    schema: CompiledSchema,
    forward: ForwardRequest,
    raw_arguments: Vec<u8>,
}

impl PreparedCall {
    fn decision_record<'a>(
        &'a self,
        trace_id: &'a TraceId,
        timestamp: UnixMillis,
        policy_bundle_version: u64,
        decision: ReceiptDecision,
        refusal_reason: Option<Reason>,
    ) -> SpoolRecordInput<'a> {
        SpoolRecordInput {
            timestamp,
            trace_id,
            txn: &self.verified.claims.txn,
            sub: &self.verified.claims.sub,
            actor: &self.verified.agent.spiffe_id,
            backend: Some(&self.resolved.backend.name),
            tool: Some(&self.tool.name),
            tool_pin: Some(self.tool.pin.digest),
            raw_arguments: &self.raw_arguments,
            policy_bundle_version,
            decision,
            refusal_reason,
            operation_id: None,
            dispatch_outcome: None,
        }
    }
}

/// Take the one-use approval only after inventory, relationship and spool admission.
struct PolicyInput<'a> {
    request: EngineCallRequest<'a>,
    advisor: Option<OpaAdvisor>,
    approval: Option<ApprovedWrite>,
    receipt_spool: Option<Arc<ReceiptSpoolGate>>,
    verified_record: Option<super::relationship::VerifiedRecordAccess>,
    now: UnixMillis,
}

/// Only a sealed call may deposit intent facts. Only a successful deposit
/// gives the remaining stages the body and headers to publish.
struct SealedCall {
    allowed: Allowed<Vec<u8>>,
    headers: Vec<(String, String)>,
    facts: IntentFacts,
    proof: Option<String>,
}

struct DepositedCall {
    allowed: Allowed<Vec<u8>>,
    headers: Vec<(String, String)>,
}

impl SealedCall {
    fn deposit(self, slot: &FactsSlot) -> Result<DepositedCall, Reason> {
        let Self {
            allowed,
            headers,
            facts,
            proof,
        } = self;
        let operation = allowed.operation.clone();
        match proof {
            Some(proof) => {
                slot.put_approved(operation, facts, &allowed.target, &allowed.payload, proof)
            }
            None => slot.put_bound(operation, facts, &allowed.target, &allowed.payload),
        }
        .map_err(|_| Reason::PolicyError)?;
        Ok(DepositedCall { allowed, headers })
    }
}

fn unavailable(trace: &TraceId, retry_after_secs: u32) -> Refusal {
    Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
        .with_trace(trace.clone())
        .with_retry_after_secs(retry_after_secs)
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
    /// The call's place among those its caller may hold, from admission until
    /// the request path ends and the ports are dropped.
    share: Option<CallerShare>,
    /// The tool the Engine allowed, for the dispatch-time revocation and assurance checks.
    allowed_tool: Option<ToolName>,
    /// The MCP headers `forward_tools_call` wrote for the allowed call.
    upstream: Vec<(String, String)>,
    pending_list: Option<PendingList>,
    /// The slot gate 3 took of the route's call rate.
    call_slot: Option<Reservation>,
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
                share: None,
                allowed_tool: None,
                upstream: Vec::new(),
                pending_list: None,
                call_slot: None,
            },
            response,
        )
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
                // A kill since the first mask must stop the prepared reply.
                // Check the tools and the caller against one replica snapshot.
                if let Some(list) = &self.pending_list {
                    selectors.extend(
                        list.tools
                            .iter()
                            .map(|name| Selector::tool(&tenant, &resolved.backend.name, name)),
                    );
                }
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
            .and_then(release_view)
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
        if tool.effect().is_write() && value.as_str()?.is_empty() {
            return None;
        }
        Some(tatarus_crypto::sha256(&to_canonical_bytes(value)))
    }

    fn prepare_call(&self, call: &Call<'_>) -> Result<PreparedCall, Refusal> {
        let trace = &call.trace_id;
        let missing =
            || Refusal::new(Reason::PolicyError, Stage::Authorize).with_trace(trace.clone());
        let invalid = |reason| Refusal::new(reason, Stage::Validate).with_trace(trace.clone());
        let resolved = self
            .resolved_route(&call.route)
            .cloned()
            .ok_or_else(missing)?;
        let verified = self.verified.clone().ok_or_else(missing)?;
        let peer = self.peer.clone().ok_or_else(missing)?;

        // Gate 4, first half: one strict JSON-RPC `tools/call` whose
        // mirrored headers agree with its body.
        let headers = self.header_map();
        let classified = classify(&headers, &self.body)
            .map_err(|rejected| rejected.refusal(Some(call.trace_id.clone())))?;
        let era = classified.era();
        let session: Option<SessionId> = classified.session().cloned();
        // `local_answer` answers an unknown session with 404 before this; a
        // caller that skipped it is still refused here.
        if era == Era::Legacy && !self.holds_session(call, session.as_ref()) {
            return Err(invalid(Reason::PolicyError));
        }
        let Request::ToolsCall(tools_call) = classified.into_request() else {
            return Err(invalid(Reason::UnsupportedOperation));
        };
        let tool = self
            .trust
            .registry
            .tool(&resolved.backend.name, tools_call.name())
            .cloned()
            .ok_or_else(|| invalid(Reason::ToolUnavailable))?;
        let input_schema = tool
            .definition
            .get("inputSchema")
            .ok_or_else(|| invalid(Reason::ToolUnavailable))?;
        let bindings = HeaderBindings::from_input_schema(input_schema)
            .map_err(|_| invalid(Reason::ToolUnavailable))?;
        let verified_call = tools_call
            .verify_headers(&headers, &bindings)
            .map_err(|rejected| rejected.refusal(Some(call.trace_id.clone())))?;
        let schema = compile(input_schema, &SchemaLimits::DEFAULT)
            .map_err(|_| invalid(Reason::ToolUnavailable))?;
        let upstream = Upstream::new(
            verified_call.call().revision(),
            session.as_ref(),
            &self.shared.config().implementation,
        );
        let forward = forward_tools_call(&verified_call, &upstream)
            .map_err(|_| invalid(Reason::PolicyError))?;
        let raw_arguments = Self::forwarded_arguments(
            forward.body(),
            verified_call.call().id(),
            &tool.name,
            verified_call.call().arguments(),
        )
        .ok_or_else(|| invalid(Reason::PolicyError))?;
        Ok(PreparedCall {
            resolved,
            verified,
            peer,
            era,
            tool,
            verified_call,
            schema,
            forward,
            raw_arguments,
        })
    }

    /// Inventory is a blocking dependency. Check freshness again when it returns.
    fn check_inventory(
        &self,
        call: &Call<'_>,
        prepared: &PreparedCall,
    ) -> Result<UnixMillis, Refusal> {
        let trace = &call.trace_id;
        let invalid = |reason| Refusal::new(reason, Stage::Validate).with_trace(trace.clone());
        let tool = &prepared.tool;
        let backend = &prepared.resolved.backend;
        if self
            .assured_route(&call.route, &tool.name, self.shared.now())
            .is_none()
        {
            return Err(invalid(Reason::ToolUnavailable));
        }
        // A direct tools/call contains no definition. Fetch it before
        // taking a budget reservation, recording intent or minting a token.
        let Ok(served) = self.shared.inventory.list(backend) else {
            tracing::warn!(backend = backend.name.as_str(), "MCP inventory unavailable");
            return Err(invalid(Reason::DependencyUnavailable));
        };
        let now = self.still_current(call, &prepared.verified.claims)?;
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
            return Err(invalid(Reason::ToolUnavailable));
        }
        Ok(now)
    }

    /// The time, if the trust and the credential the call was admitted under
    /// are still in force. Checked after every blocking dependency.
    fn still_current(
        &self,
        call: &Call<'_>,
        claims: &DelegationClaims,
    ) -> Result<UnixMillis, Refusal> {
        let invalid =
            |reason| Refusal::new(reason, Stage::Validate).with_trace(call.trace_id.clone());
        let now = self.shared.now();
        if !Arc::ptr_eq(&self.trust, &self.shared.trust()) {
            return Err(invalid(Reason::StaleBundle));
        }
        if now >= UnixMillis::from_secs(claims.exp) {
            return Err(invalid(Reason::InvalidToken));
        }
        Ok(now)
    }

    /// Whether the gateway answers this caller itself: only an agent the
    /// signed Registry grants something on the route's server, and no more
    /// often than [`DiscoveryLimiter`] allows (ADR 0033). Such a request is
    /// not a call: it gives back the slot gate 3 took of the route's rate,
    /// before its body had said what it was.
    ///
    /// [`DiscoveryLimiter`]: super::limiter::DiscoveryLimiter
    fn admit_discovery(&self, call: &Call<'_>) -> Result<(), Refusal> {
        let trace = &call.trace_id;
        let refuse = |reason, stage| Refusal::new(reason, stage).with_trace(trace.clone());
        let (Some(resolved), Some(verified), Some(pod)) = (
            self.resolved_route(&call.route),
            self.verified.as_ref(),
            self.peer.as_ref().and_then(PresentedPeer::pod_uid),
        ) else {
            return Err(refuse(Reason::PolicyError, Stage::Validate));
        };
        // The credential or trust snapshot may have changed while we waited
        // for the body. Most local answers have no later inventory check.
        let now = self.still_current(call, &verified.claims)?;
        let backend = &resolved.backend.name;
        if !self
            .trust
            .registry
            .maximum_grants(&verified.agent.name)
            .iter()
            .any(|(granted, _)| *granted == backend)
        {
            return Err(refuse(Reason::PolicyDenied, Stage::Authorize));
        }
        let caller = (
            call.route.clone(),
            verified.agent.spiffe_id.clone(),
            pod.clone(),
        );
        let rate = resolved.route.rate_per_minute;
        self.shared
            .with_discovery(|limiter| limiter.take(caller, rate, now))
            .map_err(|_| unavailable(trace, 1))?
            .map_err(|limited| {
                refuse(Reason::RateLimited, Stage::Admit)
                    .with_retry_after_secs(limited.retry_after_secs)
            })?;
        if let Some(slot) = self.call_slot {
            self.shared
                .with_limiter(|limiter| limiter.release(slot))
                .map_err(|_| unavailable(trace, 1))?;
        }
        Ok(())
    }

    /// Runs `f` on what a session of this call's caller on this route is bound
    /// to, or gives `None` when the call has no verified caller and pod.
    fn with_session_binding<T>(
        &self,
        call: &Call<'_>,
        f: impl FnOnce(&SessionBinding<'_>) -> T,
    ) -> Option<T> {
        let resolved = self.resolved_route(&call.route)?;
        let verified = self.verified.as_ref()?;
        let pod = self.peer.as_ref()?.pod_uid()?;
        let subject = verified.claims.sub.to_string();
        Some(f(&SessionBinding {
            tenant: self.shared.tenant(),
            subject: &subject,
            actor: verified.agent.spiffe_id.as_str(),
            pod: pod.as_str(),
            route: call.route.as_str(),
            entry: entry_digest(resolved)?,
        }))
    }

    fn holds_session(&self, call: &Call<'_>, session: Option<&SessionId>) -> bool {
        let now = self.shared.now();
        session.is_some_and(|session| {
            self.with_session_binding(call, |binding| {
                self.shared.sessions().holds(session, binding, now)
            }) == Some(true)
        })
    }

    /// Opens a legacy session with an identifier of the gateway's own. Nothing
    /// is asked of the tool server.
    fn initialize(&self, call: &Call<'_>, request: &InitializeRequest) -> LocalAnswer {
        let now = self.shared.now();
        let issued = self
            .with_session_binding(call, |binding| self.shared.sessions().issue(binding, now))
            .flatten();
        match issued {
            Some(session) => LocalAnswer::Served(initialize_reply(
                request.id(),
                request.client().requested_version(),
                &self.shared.config().implementation,
                &session,
            )),
            None => LocalAnswer::Refused(refusal_reply(
                Some(request.id()),
                &unavailable(&call.trace_id, 1),
            )),
        }
    }

    /// The tools this caller may see, from the backend's live list held to the
    /// signed pins. The list is a mask, not a grant: every call is still
    /// decided on its own, and the Token Service may refuse a scope that the
    /// caller's tree does not hold.
    fn list_tools(
        &mut self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
        request: &ToolsListRequest,
    ) -> Result<HttpReply, Refusal> {
        let trace = &call.trace_id;
        let refuse = |reason| Refusal::new(reason, Stage::Validate).with_trace(trace.clone());
        // The whole list is one page: the gateway issues no cursor, so it
        // honours none.
        if request.cursor().is_some() {
            return Err(refuse(Reason::InvalidArguments));
        }
        let (Some(resolved), Some(verified)) =
            (self.resolved_route(&call.route), self.verified.as_ref())
        else {
            return Err(refuse(Reason::PolicyError));
        };
        let backend = &resolved.backend;
        if backend.review_status(self.shared.now()).tools_hidden() {
            return Err(refuse(Reason::ToolUnavailable));
        }
        // A served list writes a receipt, so it stops where a dispatch does:
        // what is left of the spool is for the calls already in flight.
        if let Some(spool) = self
            .shared
            .receipt_spool()
            .map_err(|_| unavailable(trace, 1))?
            && let Admission::Refuse { retry_after_secs } = spool.admit_for_dispatch()
        {
            return Err(unavailable(trace, retry_after_secs));
        }
        let Ok(served) = self.shared.inventory.list(backend) else {
            tracing::warn!(backend = backend.name.as_str(), "MCP inventory unavailable");
            return Err(refuse(Reason::DependencyUnavailable));
        };
        // All tools see one immutable policy store. Hold the engine lock only
        // long enough to take the snapshot, then evaluate outside the lock.
        let policy = self
            .shared
            .inspect_engine(|engine| engine.policy_snapshot())
            .map_err(|_| unavailable(trace, 1))?;
        let now = self.still_current(call, &verified.claims)?;
        let candidates = self.callable_tools(call, admitted, resolved, verified, &served, now)?;
        let mut publication =
            self.shared.publication.as_ref().and_then(|check| {
                check.begin(&self.trust.roots, &verified.claims, candidates.len())
            });
        let visible: BTreeSet<ToolName> = candidates
            .iter()
            .filter(|tool| {
                let input = self.listing_input(resolved, verified, tool, now);
                let decision = evaluate(&policy, &input);
                if let Some(sample) = &mut publication {
                    sample.observe(&input, &decision);
                }
                matches!(decision, Decision::Allow(_))
            })
            .map(|tool| tool.name.clone())
            .collect();
        let mut result = Object::new();
        result
            .insert("tools", Value::Array(served))
            .map_err(|_| refuse(Reason::PolicyError))?;
        let served = Value::Object(result);
        let filtered =
            filter_tools_list(&served, &visible, request.revision().era()).map_err(|error| {
                Refusal::new(error.reason(), error.stage()).with_trace(trace.clone())
            })?;
        let kept_tools = filtered.kept_names().clone();
        if kept_tools.is_empty() {
            tracing::info!(
                backend = backend.name.as_str(),
                callable = candidates.len(),
                "tools/list is empty for this caller; a tool is shown only when the Registry \
                 pin, the agent's grant and a policy permit for tools/list all allow it"
            );
        }
        let reply = filtered.reply(request.id());
        self.pending_list = Some(PendingList {
            tools: kept_tools,
            policy,
            publication,
            token: admitted
                .token()
                .cloned()
                .ok_or_else(|| refuse(Reason::InvalidToken))?,
        });
        Ok(reply)
    }

    /// The registered tools on `served` that a call could reach now, before
    /// policy: pinned, granted to the agent, assured on this route and not
    /// killed.
    fn callable_tools<'a>(
        &'a self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
        resolved: &Resolved,
        verified: &Verified,
        served: &[Value],
        now: UnixMillis,
    ) -> Result<Vec<&'a ToolEntry>, Refusal> {
        let registry = &self.trust.registry;
        let backend = &resolved.backend.name;
        let pins = registry.check_tools_list_at(backend, served, now);
        let grants = registry.maximum_grants(&verified.agent.name);
        let mut callable = Vec::new();
        for entry in pins.served() {
            let Some(tool) = entry
                .name
                .as_ref()
                .filter(|_| entry.verdict.is_visible())
                .and_then(|name| registry.tool(backend, name))
            else {
                continue;
            };
            if !grants.contains(&(backend, &tool.scope))
                || self.assured_route(&call.route, &tool.name, now).is_none()
            {
                continue;
            }
            let revocation = self.view(admitted.token(), Some(&tool.name)).map_err(|_| {
                Refusal::new(Reason::StaleFreshness, Stage::Validate)
                    .with_trace(call.trace_id.clone())
            })?;
            if !revocation.listed {
                callable.push(tool);
            }
        }
        Ok(callable)
    }

    /// What policy is asked about one tool of a list: `tools/list`, with no
    /// arguments. A hold specific to `tools/call` leaves the tool visible.
    /// A hold on `tools/list` itself withholds it.
    fn listing_input(
        &self,
        resolved: &Resolved,
        verified: &Verified,
        tool: &ToolEntry,
        now: UnixMillis,
    ) -> DecisionInput {
        let backend = &resolved.backend;
        DecisionInput {
            dispatch: None,
            principal: Principal {
                id: verified.agent.spiffe_id.clone(),
                entry: verified.agent.name.clone(),
                trust_tier: verified.agent.trust_tier(),
                autonomy_level: verified.agent.autonomy_level(),
            },
            action: PolicyAction::ToolsList,
            resource: Tool {
                namespace: backend.namespace.clone(),
                backend: backend.name.clone(),
                name: tool.name.clone(),
                classes: tool.action_classes(),
                effect: tool.effect(),
                server_trust_tier: backend.trust_tier(),
                agentic: backend.agentic(),
            },
            context: CallContext {
                sub: verified.claims.sub.clone(),
                scope: verified.claims.scope.names().cloned().collect(),
                tree: self.shared.taint_view(
                    verified.agent.spiffe_id.namespace(),
                    &verified.claims.txn,
                    now,
                ),
                input: serde_json::json!({}),
                arg_zones: serde_json::json!({}),
                task_grant: GrantContext::default(),
                record_in_task_scope: false,
                mode: EnforcementMode::Gateway,
                high_assurance: false,
                hops_left: verified.claims.hops_left,
                key_custody: self.trust.roots.custody(),
                approved_rules: VerifiedApprovals::none(),
            },
        }
    }

    fn check_relationship_and_spool(
        &self,
        call: &Call<'_>,
        prepared: &PreparedCall,
        now: UnixMillis,
    ) -> Result<
        (
            Option<Arc<ReceiptSpoolGate>>,
            Option<super::relationship::VerifiedRecordAccess>,
        ),
        Refusal,
    > {
        let receipt_spool = self
            .shared
            .receipt_spool()
            .map_err(|_| unavailable(&call.trace_id, 1))?;
        let relationship = self
            .shared
            .relationship()
            .map_err(|_| unavailable(&call.trace_id, 1))?;
        let verified_record = if let Some(gate) = relationship {
            match gate.check(&super::relationship::RelationshipCheckInput {
                route: &call.route,
                backend: &prepared.resolved.backend.name,
                subject: &prepared.verified.claims.sub,
                task_id_raw: prepared.verified.claims.txn.as_str(),
                arguments: prepared.verified_call.call().arguments(),
                tool_name: &prepared.tool.name,
                tool_effect: prepared.tool.effect(),
                trace_id: &call.trace_id,
                clock: self.shared.clock(),
            }) {
                Ok(proof) => proof,
                Err(refusal) => {
                    if let Some(spool) = &receipt_spool {
                        let policy_bundle_version = self
                            .shared
                            .inspect_engine(|engine| engine.policy_store().floor_version().0)
                            .unwrap_or(0);
                        let record = prepared.decision_record(
                            &call.trace_id,
                            now,
                            policy_bundle_version,
                            ReceiptDecision::Deny,
                            Some(refusal.reason),
                        );
                        if let Err(fault) = spool.record(&record) {
                            tracing::error!(%fault, "relationship denial was not recorded");
                        }
                    }
                    return Err(refusal);
                }
            }
        } else {
            None
        };
        if let Some(spool) = &receipt_spool
            && let Admission::Refuse { retry_after_secs } = spool.admit_for_dispatch()
        {
            return Err(unavailable(&call.trace_id, retry_after_secs));
        }
        Ok((receipt_spool, verified_record))
    }

    fn policy_input<'a>(
        &'a self,
        call: &'a Call<'_>,
        prepared: &'a PreparedCall,
    ) -> Result<PolicyInput<'a>, Refusal> {
        let (index, key) = self.shared.zones();
        let arg_zones =
            derive_arg_zones(&prepared.raw_arguments, index, key).map_err(|reason| {
                Refusal::new(reason, Stage::Validate).with_trace(call.trace_id.clone())
            })?;
        let operation_bytes = random_array::<16>().map_err(|_| {
            Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                .with_trace(call.trace_id.clone())
        })?;
        let operation = OperationId::from_random(operation_bytes);
        let verified = &prepared.verified;
        let tool = &prepared.tool;
        let backend = &prepared.resolved.backend;
        let target = Self::tool_target(tool, &backend.resource);
        let now = self.check_inventory(call, prepared)?;
        let (receipt_spool, verified_record) =
            self.check_relationship_and_spool(call, prepared, now)?;
        let advisor = self
            .shared
            .advisor()
            .map_err(|_| unavailable(&call.trace_id, 1))?;
        let approval = self.shared.authority.take_write(
            &verified.claims,
            &verified.agent.spiffe_id,
            &backend.name,
            prepared.forward.body(),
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
                namespace: backend.namespace.clone(),
                backend: backend.name.clone(),
                name: tool.name.clone(),
                classes: tool.action_classes(),
                effect: tool.effect(),
                server_trust_tier: backend.trust_tier(),
                agentic: backend.agentic(),
            },
            schema: &prepared.schema,
            raw_arguments_json: &prepared.raw_arguments,
            arg_zones,
            sub: verified.claims.sub.clone(),
            pod: prepared.peer.pod_uid().cloned(),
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
            route: Some(&prepared.resolved.route.id),
            request_payload: prepared.forward.body(),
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
            estimated_budget_units: self.shared.config().estimated_units,
            outage_share: OutageShare::CONNECTED,
            consult_advisor: advisor.is_some(),
            operation_id: operation,
            target,
            hold_ticket_id: None,
        };
        Ok(PolicyInput {
            request,
            advisor,
            approval,
            receipt_spool,
            verified_record,
            now,
        })
    }

    fn decide(
        &self,
        admitted: &Admitted<'_>,
        request: &EngineCallRequest<'_>,
        advisor: Option<OpaAdvisor>,
        verified_record: Option<super::relationship::VerifiedRecordAccess>,
        now: UnixMillis,
    ) -> Result<(EngineReply<EngineAllowed>, u64), Refusal> {
        // Each call has its own handle on OPA. The engine is not held while it
        // answers, so a slow answer keeps only its own call waiting.
        let mut opa = advisor;
        let advisor: &mut dyn PolicyAdvisorPort = match &mut opa {
            Some(opa) => opa,
            None => &mut NoOpAdvisor,
        };
        let record_proof = super::relationship::ScopedRecordProof::install(verified_record);
        let output = self
            .shared
            .engine()
            .evaluate_gateway_call(request, advisor, self.shared.clock())
            .map_err(|_| unavailable(request.trace_id, 1))?;
        drop(record_proof);
        let policy_bundle_version = output.record.floor_version.0;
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
        Ok((reply, policy_bundle_version))
    }

    /// Redeem only a permit covering this request under the active policy store.
    fn seal_dispatch(
        &self,
        prepared: &PreparedCall,
        request: &EngineCallRequest<'_>,
        allowed: Allowed<EngineAllowed>,
        approval: Option<ApprovedWrite>,
        now: UnixMillis,
    ) -> Result<SealedCall, Reason> {
        let tool = &prepared.tool;
        let verified = &prepared.verified;
        let resolved = &prepared.resolved;
        check_write_scope(&request.target)?;
        let idempotency_key_digest = Self::idempotency_digest(tool, &prepared.verified_call);
        let has_write_proof = approval.is_some() && idempotency_key_digest.is_some();
        if allowed.operation != request.operation_id
            || allowed.target != request.target
            || !allowed.payload.covers(request)
            || (tool.effect().is_write() && !has_write_proof)
            || approval
                .as_ref()
                .is_some_and(|a| !a.matches_policy(allowed.policy_version))
            || allowed.payload.request_digest() != allowed.request_digest
            || allowed.payload.registry_version() != allowed.registry_version
            || allowed.payload.policy_version() != allowed.policy_version
        {
            return Err(Reason::PolicyError);
        }
        // Checked here, before the intent is written or a credential
        // minted, by the rule the server applies when it sets them.
        let Some(upstream_headers) = upstream_headers(prepared.forward.headers()) else {
            return Err(Reason::PolicyError);
        };
        let Some(versions) = allowed
            .payload
            .policy_bundle_versions()
            .and_then(|versions| BundleVersions::new(versions).ok())
        else {
            return Err(Reason::PolicyError);
        };
        if !Arc::ptr_eq(&self.trust, &self.shared.trust()) {
            return Err(Reason::StaleBundle);
        }
        let Ok(revocation_seq) = self.shared.with_replica(|replica| replica.head().sequence) else {
            return Err(Reason::DependencyUnavailable);
        };
        let task_grant = match allowed.payload.task_grant_digest() {
            Some(digest) => {
                let Some(grant) = request.task_grant.as_ref().filter(|g| g.digest() == digest)
                else {
                    return Err(Reason::PolicyError);
                };
                Some(Box::new(grant.record().clone()))
            }
            None => None,
        };
        // A registered restriction can expire before the approved task.
        // The Token Service also caps the credential at this intent deadline.
        let timeout = now.plus(self.shared.config().message_timeout);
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
        let dispatch = match self.shared.inspect_engine(|engine| {
            allowed
                .payload
                .into_authorized_dispatch(engine.policy_store(), seal, self.shared.now())
        }) {
            Ok(Ok(dispatch)) => dispatch,
            Ok(Err(_)) => return Err(Reason::PolicyError),
            Err(_) => return Err(Reason::DependencyUnavailable),
        };
        let Ok(body) = dispatch.consume_for_send(self.shared.now(), |bytes, _| bytes.to_vec())
        else {
            return Err(Reason::PolicyError);
        };
        let facts = IntentFacts {
            txn: verified.claims.txn.clone(),
            sub: verified.claims.sub.clone(),
            actor: verified.agent.spiffe_id.clone(),
            backend: resolved.backend.name.clone(),
            tool: tool.name.clone(),
            target: resolved.backend.resource.clone(),
            idempotency_key_digest,
            tool_pin: tool.pin.digest,
            registry_version: self.trust.registry.version(),
            policy_bundle_versions: versions,
            revocation_seq,
            call_deadline,
            task_grant,
            approval_h: approval.as_ref().map(|a| a.h),
        };
        Ok(SealedCall {
            allowed: Allowed {
                operation: allowed.operation,
                target: allowed.target,
                request_digest: allowed.request_digest,
                registry_version: allowed.registry_version,
                policy_version: allowed.policy_version,
                payload: body,
            },
            headers: upstream_headers,
            facts,
            proof: approval.map(|a| a.proof),
        })
    }

    /// Publish response state only after both tracking and release admission succeed.
    fn track_and_publish(
        &mut self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
        prepared: PreparedCall,
        receipt_spool: Option<&ReceiptSpoolGate>,
        policy_bundle_version: u64,
        deposited: DepositedCall,
    ) -> Result<Allowed<Vec<u8>>, Reason> {
        let DepositedCall { allowed, headers } = deposited;
        let operation = &allowed.operation;
        let PreparedCall {
            resolved,
            verified,
            era,
            tool,
            verified_call,
            raw_arguments,
            ..
        } = prepared;
        if let Some(spool) = receipt_spool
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
            return Err(Reason::DependencyUnavailable);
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
            if let Some(spool) = receipt_spool {
                spool.discard_pending(operation);
            }
            tracing::error!(%fault, %operation, "vault release grant was not issued");
            return Err(super::release::admission_reason(fault));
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
        self.upstream = headers;
        Ok(allowed)
    }

    fn evaluate(
        &mut self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
    ) -> Result<EngineReply<Vec<u8>>, Refusal> {
        let prepared = self.prepare_call(call)?;
        let PolicyInput {
            request,
            advisor,
            approval,
            receipt_spool,
            verified_record,
            now,
        } = self.policy_input(call, &prepared)?;
        let (reply, version) = self.decide(admitted, &request, advisor, verified_record, now)?;
        let spool = receipt_spool.as_deref();
        let allowed = match reply.answer {
            EngineAnswer::Allow(allowed) => allowed,
            EngineAnswer::Refuse(refusal) => {
                if let Some(spool) = spool
                    && let Err(fault) = spool.record(&prepared.decision_record(
                        &call.trace_id,
                        self.shared.now(),
                        version,
                        ReceiptDecision::Deny,
                        Some(refusal.reason),
                    ))
                {
                    tracing::error!(%fault, "policy denial was not recorded");
                }
                return Err(refusal);
            }
            EngineAnswer::Pause(pending) => {
                if let Some(spool) = spool
                    && let Err(fault) = spool.record(&prepared.decision_record(
                        &call.trace_id,
                        self.shared.now(),
                        version,
                        ReceiptDecision::RequireApproval,
                        None,
                    ))
                {
                    tracing::error!(%fault, "approval hold was not recorded");
                }
                return Ok(EngineReply {
                    tag: reply.tag,
                    answer: EngineAnswer::Pause(pending),
                });
            }
        };

        // From the engine's Allow to publication, every failure closes the
        // original operation as NotSent. No backend has seen this call.
        let operation = request.operation_id.clone();
        let sealed = self.seal_dispatch(&prepared, &request, allowed, approval, now);
        let dispatch = sealed
            .and_then(|sealed| sealed.deposit(&self.slot))
            .and_then(|deposited| {
                self.track_and_publish(call, admitted, prepared, spool, version, deposited)
            });
        match dispatch {
            Ok(allowed) => Ok(EngineReply {
                tag: reply.tag,
                answer: EngineAnswer::Allow(allowed),
            }),
            Err(reason) => {
                self.slot.discard(&operation);
                match self.shared.with_engine(|engine| {
                    engine.close_operation(&operation, tatarus_core::Outcome::NotSent, None)
                }) {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::error!(%operation, "post-allow NotSent close found no open operation");
                    }
                    Err(_) => {
                        tracing::error!(%operation, "post-allow NotSent close failed");
                    }
                }
                let mut refusal =
                    Refusal::new(reason, Stage::Authorize).with_trace(call.trace_id.clone());
                if reason == Reason::DependencyUnavailable {
                    refusal = refusal.with_retry_after_secs(1);
                }
                Err(refusal)
            }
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

    /// The MCP handshake and the tool list (ADR 0033). `tools/call`, and
    /// anything the classifier refuses, take gates 4 to 8, which refuse the
    /// latter with the same reason.
    fn local_answer(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> Option<LocalAnswer> {
        let classified = classify(&self.header_map(), &self.body).ok()?;
        let era = classified.era();
        let session = classified.session().cloned();
        let request = classified.into_request();
        if !matches!(request, Request::ToolsCall(_))
            && let Err(refusal) = self.admit_discovery(call)
        {
            return Some(LocalAnswer::Refused(refusal_reply(request.id(), &refusal)));
        }
        if let Request::Initialize(request) = &request {
            return Some(self.initialize(call, request));
        }
        if era == Era::Legacy && !self.holds_session(call, session.as_ref()) {
            return Some(LocalAnswer::Refused(session_not_found_reply(request.id())));
        }
        let reply = match request {
            Request::ToolsCall(_) | Request::Initialize(_) => return None,
            Request::Initialized | Request::Cancelled(_) => accepted_reply(),
            Request::Ping(id) => ping_reply(&id),
            Request::Discover(discover) => {
                discover_reply(discover.id(), &self.shared.config().implementation)
            }
            Request::ToolsList(list) => match self.list_tools(call, admitted, &list) {
                Ok(reply) => reply,
                Err(refusal) => {
                    return Some(LocalAnswer::Refused(refusal_reply(
                        Some(list.id()),
                        &refusal,
                    )));
                }
            },
        };
        Some(LocalAnswer::Served(reply))
    }

    fn answer_leaving(&mut self, call: &Call<'_>) -> Result<(), Refusal> {
        let Some(list) = &self.pending_list else {
            return Ok(());
        };
        // Keep the list in place so selectors() includes every visible tool.
        let result = self.release_list(call, list);
        if result.is_ok()
            && let Some(sample) = &list.publication
        {
            sample.publish();
        }
        self.pending_list = None;
        result
    }
}

impl RoutePorts {
    fn release_list(&self, call: &Call<'_>, list: &PendingList) -> Result<(), Refusal> {
        let (Some(resolved), Some(verified)) = (&self.route, &self.verified) else {
            return Err(Refusal::new(Reason::PolicyError, Stage::InspectAndRecord)
                .with_trace(call.trace_id.clone()));
        };
        // A host can replace the engine with different rules under the same
        // version numbers. The retained Arc keeps the old allocation alive.
        let current = self
            .shared
            .inspect_engine(|engine| Arc::ptr_eq(&list.policy, &engine.policy_snapshot()))
            .map_err(|_| unavailable(&call.trace_id, 1))?;
        if !current {
            return Err(Refusal::new(Reason::StaleBundle, Stage::InspectAndRecord)
                .with_trace(call.trace_id.clone()));
        }
        // A grant debit can hold the engine lock after the PEP sampled
        // revocation. Check the caller and all visible tools together again.
        let refuse = |reason| {
            Refusal::new(reason, Stage::InspectAndRecord).with_trace(call.trace_id.clone())
        };
        let view = self
            .view(Some(&list.token), None)
            .map_err(|_| refuse(Reason::StaleFreshness))?;
        if view.listed {
            return Err(refuse(Reason::Revoked));
        }
        // Check trust, expiry and route assurance after both waits.
        let now = self.still_current(call, &verified.claims)?;
        if resolved.backend.review_status(now).tools_hidden()
            || list
                .tools
                .iter()
                .any(|name| self.assured_route(&call.route, name, now).is_none())
        {
            return Err(
                Refusal::new(Reason::ToolUnavailable, Stage::InspectAndRecord)
                    .with_trace(call.trace_id.clone()),
            );
        }
        let spool = self
            .shared
            .receipt_spool()
            .map_err(|_| unavailable(&call.trace_id, 1))?;
        let Some(spool) = spool else {
            return Ok(());
        };
        spool
            .record(&SpoolRecordInput {
                timestamp: now,
                trace_id: &call.trace_id,
                txn: &verified.claims.txn,
                sub: &verified.claims.sub,
                actor: &verified.agent.spiffe_id,
                backend: Some(&resolved.backend.name),
                tool: None,
                tool_pin: None,
                raw_arguments: b"{}",
                policy_bundle_version: list.policy.floor_version().0,
                decision: ReceiptDecision::Allow,
                refusal_reason: None,
                operation_id: None,
                dispatch_outcome: None,
            })
            .map_err(|fault| {
                tracing::error!(%fault, "tool list was not recorded and is withheld");
                Refusal::new(Reason::RecordUnavailable, Stage::InspectAndRecord)
                    .with_trace(call.trace_id.clone())
            })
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

    /// Gate 3. The caller must have room among the calls it may hold, and the
    /// route must have a slot left in its rate. The caller's own limit comes
    /// first: a route's rate is shared by everyone who may call it, and a call
    /// that is refused here takes nothing from the others.
    fn admit(&mut self, call: &Call<'_>, _token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        // Gate 2 has verified a credential, and the Registry admits no agent
        // outside a namespace. A call without either has no tenant to count
        // it under and is refused.
        let verified = self.verified.as_ref().ok_or(PortFailure::Malformed)?;
        let tenant = verified
            .agent
            .spiffe_id
            .namespace()
            .ok_or(PortFailure::Malformed)?;
        let Some(share) = self
            .shared
            .callers()
            .take(tenant, verified.claims.txn.clone())
            .map_err(|_| PortFailure::Unavailable)?
        else {
            tracing::debug!(
                agent = %verified.agent.spiffe_id,
                "the caller holds all the calls it may; refused at gate 3"
            );
            return Ok(AdmissionAnswer::RateLimited {
                retry_after_secs: Some(1),
            });
        };
        let rate = self
            .route
            .as_ref()
            .and_then(|resolved| resolved.route.rate_per_minute);
        let now = self.shared.now();
        let reserved = self
            .shared
            .with_limiter(|limiter| limiter.reserve(&call.route, rate, now))
            .map_err(|_| PortFailure::Unavailable)?;
        self.call_slot = reserved.as_ref().ok().copied();
        Ok(match reserved {
            Ok(reservation) => {
                self.share = Some(share);
                AdmissionAnswer::Admitted(reservation)
            }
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
        Ok(self
            .evaluate(call, admitted)
            .unwrap_or_else(|refusal| Self::refuse_with(admitted, refusal)))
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

/// The signed route and backend entries a call resolved, as one digest: the
/// version of the entry a session is bound to.
fn entry_digest(resolved: &Resolved) -> Option<Sha256Digest> {
    serde_json::to_vec(&(&resolved.route, &resolved.backend))
        .ok()
        .map(|bytes| tatarus_crypto::sha256(&bytes))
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

    #[test]
    fn high_impact_writes_are_out_of_scope_before_intent() {
        use tatarus_core::{ActionClass, ActionClasses, Effect};

        let check = |effect, classes| {
            check_write_scope(&Target {
                audience: None,
                kind: TargetKind::Tool,
                classes,
                effect,
            })
        };
        let denied = Err(Reason::PolicyDenied);
        for class in ActionClass::HIGH_IMPACT {
            let mixed = [ActionClass::InternalRecord, class];
            let classes = ActionClasses::from_recorded(Some(&mixed));
            assert_eq!(check(Effect::Additive, classes.clone()), denied);
            assert_eq!(check(Effect::Destructive, classes.clone()), denied);
            assert_eq!(check(Effect::ReadOnly, classes), Ok(()));
        }
        let unknown = ActionClasses::most_dangerous();
        assert_eq!(check(Effect::Additive, unknown), denied);
        let internal = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
        assert_eq!(check(Effect::Additive, internal), Ok(()));
    }

    #[test]
    fn release_reads_require_a_current_heartbeat_even_on_a_live_tree() {
        use std::time::Duration;

        use tatarus_revocation_state::revocation::{Authority, Replica};
        use tatarus_revocation_state::signing_key_from_seed;

        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("kills");
        Authority::initialize(&journal).unwrap();
        let entry = || signing_key_from_seed(&[47; 32]).unwrap();
        let freshness = || signing_key_from_seed(&[83; 32]).unwrap();
        let authority = Authority::open(&journal, "cluster-a", entry(), freshness()).unwrap();
        let mut replica =
            Replica::new("cluster-a", entry().public_key(), freshness().public_key()).unwrap();
        let selectors = [Selector {
            tenant: "finance".into(),
            kind: Kind::Tenant,
            value: "finance".into(),
        }];
        let time = 1_796_309_511_000;
        let now = Instant::now();
        let live = Some(1_796_309_510_999);
        assert!(release_view(replica.view(&selectors, live, now).unwrap()).is_err());
        replica
            .apply_heartbeat(&authority.heartbeat(time).unwrap(), time, now)
            .unwrap();
        for start in [live, Some(time), None] {
            let at = |ms| {
                let observed = now.checked_add(Duration::from_millis(ms)).unwrap();
                replica.view(&selectors, start, observed).unwrap()
            };
            assert_eq!(at(4_999).tree_predates_heartbeat, start == live);
            assert!(release_view(at(4_999)).is_ok());
            for age in [5_000, 5_001, 30_000, 900_000] {
                assert!(release_view(at(age)).is_err());
            }
        }
    }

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
