//! The Envoy adapter's token-exchange port over the Token Service.
//!
//! [`TokenServicePort`] answers [`tatarus_envoy::TokenExchangePort`] with a call to the Token
//! Service's exchange endpoint (`tatarus-token-api`, ADR 0015). It decides nothing about whether
//! the call may go ahead: that was decided by the gates before it. What it adds is the translation
//! between what the request path knows and what the service is asked, and the refusal to hand the
//! request path anything the service did not attest.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{
    BackendName, Clock, PodUid, ResourceUri, ScopeName, Sha256Digest, SpiffeId, ToolName,
};
use tatarus_crypto::b64_encode;
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_pep::{Caller, Port, PortFailure, TargetKind};
use tatarus_registry::{Audience, Registry};
use tatarus_token_api::wire::{
    ACCESS_TOKEN_TYPE, ActorBody, ConfirmationBody, EgressBody, ExchangeBody,
    MAX_CHAIN_CERTIFICATES, OperationBody, TOKEN_EXCHANGE_GRANT,
};
use tatarus_token_api::{AnswerFault, CallError, Issued, TokenServiceClient};
use tokio::runtime::Handle;
use tokio::time::Instant;

use crate::blocking::run_within;
use crate::intent::FactsSlot;

/// How the exchange finds the Token Service's names for what the Registry knows by URI.
///
/// The request path holds the audience as a resource URI. The Token Service names backends, and a
/// token is scoped, so the port needs the backend's name and the scope of the tool being called.
/// Answer from the same Registry the route is served from, never from the request.
pub trait ExchangeRoutes {
    /// The name of the backend whose resource URI is `audience`.
    ///
    /// `None` for an audience that is not a backend the Token Service exchanges for: an agent
    /// (a call to one is a delegation, which this port does not serve), a third-party server on
    /// the `remote_saas_mcp` track, a backend registered as agentic, or a URI the Registry does
    /// not know.
    fn backend_of(&self, audience: &ResourceUri) -> Option<BackendName>;

    /// No generic write route. A signed, exact annotation may be configured separately.
    fn annotation_scope(
        &self,
        _backend: &BackendName,
        _tool: &ToolName,
        _request: &TokenExchangeRequest<'_>,
    ) -> Option<ScopeName> {
        None
    }

    /// Opt-in scope resolver for additional Registry-assured reversible
    /// [`tatarus_core::Effect::Additive`] tools that carry verified human
    /// approval and request-bound agent proof. Defaults to `None` so no
    /// generic write route is admitted without explicit deployment wiring.
    fn reversible_write_scope(
        &self,
        _backend: &BackendName,
        _tool: &ToolName,
        _request: &TokenExchangeRequest<'_>,
    ) -> Option<ScopeName> {
        None
    }

    /// The one scope that covers `tool` at `backend` now, or `None` when the tool is not
    /// registered, is not in force (its backend is quarantined), or is in no scope.
    fn scope_of(&self, backend: &BackendName, tool: &ToolName) -> Option<ScopeName>;

    /// The one registered scope that covers a non-high-impact tool at `backend`
    /// now, used to cross-check [`Self::reversible_write_scope`] without
    /// widening read-only [`Self::scope_of`]. Defaults to [`Self::scope_of`].
    fn registered_tool_scope(&self, backend: &BackendName, tool: &ToolName) -> Option<ScopeName> {
        self.scope_of(backend, tool)
    }
}

/// [`ExchangeRoutes`] over a loaded [`Registry`].
#[derive(Clone)]
pub struct RegistryRoutes {
    registry: Arc<Registry>,
    clock: Arc<dyn Clock>,
    annotation: Option<Arc<tatarus_token_service::annotation::AnnotationGrant>>,
    reversible_writes: bool,
}

impl RegistryRoutes {
    /// Routes over `registry`, with a tool's quarantine judged at `clock`'s time.
    #[must_use]
    pub fn new(registry: Arc<Registry>, clock: Arc<dyn Clock>) -> Self {
        Self {
            registry,
            clock,
            annotation: None,
            reversible_writes: false,
        }
    }

    /// Install an operator-verified task for a single idempotent write.
    #[must_use]
    pub fn with_annotation(
        mut self,
        grant: Arc<tatarus_token_service::annotation::AnnotationGrant>,
    ) -> Self {
        self.annotation = Some(grant);
        self
    }

    /// Opt in to exchanging approval-bound tokens for Registry-assured
    /// reversible [`tatarus_core::Effect::Additive`] tools (other than
    /// `annotate_record`, which always requires [`Self::with_annotation`]).
    /// Disabled by default.
    #[must_use]
    pub const fn with_reversible_writes(mut self, enabled: bool) -> Self {
        self.reversible_writes = enabled;
        self
    }
}

impl fmt::Debug for RegistryRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryRoutes")
            .field("registry_version", &self.registry.version())
            .field("reversible_writes", &self.reversible_writes)
            .finish_non_exhaustive()
    }
}

impl ExchangeRoutes for RegistryRoutes {
    fn annotation_scope(
        &self,
        backend: &BackendName,
        tool: &ToolName,
        request: &TokenExchangeRequest<'_>,
    ) -> Option<ScopeName> {
        let grant = self.annotation.as_ref()?;
        let task = grant.task();
        let registered = self.registry.tool(backend, tool)?;
        let entry = self.registry.backend_by_name(backend)?;
        let token = request.token?;
        let Caller::Workload {
            id,
            instance: Some(pod),
        } = request.caller?
        else {
            return None;
        };
        let now = self.clock.now();
        let scope = self.registry.scope_of_at(backend, tool, now)?;
        (tool.as_str() == "annotate_record"
            && scope.as_str() == "records:write"
            && self.registry.tools_in_scope(backend, scope).len() == 1
            && entry.namespace == task.tenant
            && self
                .registry
                .agent_by_spiffe_id(id)?
                .spiffe_id
                .namespace()
                .as_ref()
                == Some(&task.tenant)
            && registered.effect() == tatarus_core::Effect::Additive
            // A highest route can admit an irreversible operation on backend
            // assurances alone. The annotation pilot requires reviewed undo.
            && !registered.is_irreversible_at(entry, now)
            && registered
                .action_classes()
                .iter()
                .eq([tatarus_core::ActionClass::InternalRecord])
            && registered.backend_enforces_preview_digest
            && (registered.preview_supported == Some(true) || registered.preview_tool.is_some())
            && registered.record_argument.as_deref() == Some("record_id")
            && registered.idempotent()
            && registered.idempotency_key_argument.as_deref() == Some("idempotency_key")
            && task.pin == registered.pin.digest
            && &task.pod == pod
            && task.parent == tatarus_crypto::sha256(request.subject_token?.expose().as_bytes())
            && grant.covers(
                &tatarus_token_service::annotation::AnnotationUse {
                    subject: &token.subject,
                    txn: &token.txn,
                    actor: id,
                    audience: request.audience,
                    gateway: request.sender_cnf_thumbprint,
                    request: request.request_digest,
                },
                now,
            ))
        .then(|| scope.clone())
    }

    fn reversible_write_scope(
        &self,
        backend: &BackendName,
        tool: &ToolName,
        request: &TokenExchangeRequest<'_>,
    ) -> Option<ScopeName> {
        if !self.reversible_writes || tool.as_str() == "annotate_record" {
            return None;
        }
        let _token = request.token?;
        let Caller::Workload {
            id,
            instance: Some(_pod),
        } = request.caller?
        else {
            return None;
        };
        self.registry.agent_by_spiffe_id(id)?;
        let registered = self.registry.tool(backend, tool)?;
        let entry = self.registry.backend_by_name(backend)?;
        let now = self.clock.now();
        let scope = self.registry.scope_of_at(backend, tool, now)?;
        (scope.as_str() != "records:write"
            && registered.effect() == tatarus_core::Effect::Additive
            && !registered.action_classes().is_high_impact()
            && !registered.is_irreversible_at(entry, now)
            && registered.backend_enforces_preview_digest
            && (registered.preview_supported == Some(true) || registered.preview_tool.is_some())
            && registered.idempotent()
            && registered.idempotency_key_argument.is_some())
        .then(|| scope.clone())
    }

    fn backend_of(&self, audience: &ResourceUri) -> Option<BackendName> {
        match self.registry.entry_by_resource(audience)? {
            Audience::Backend(entry) if !entry.agentic() => Some(entry.name.clone()),
            Audience::Backend(_) | Audience::Agent(_) | Audience::RemoteSaasMcp(_) => None,
        }
    }

    fn scope_of(&self, backend: &BackendName, tool: &ToolName) -> Option<ScopeName> {
        // Check the signed definition independently of the caller's target.
        let registered = self.registry.tool(backend, tool)?;
        if registered.effect() != tatarus_core::Effect::ReadOnly
            || registered.action_classes().is_high_impact()
        {
            return None;
        }
        self.registry
            .scope_of_at(backend, tool, self.clock.now())
            .cloned()
    }

    fn registered_tool_scope(&self, backend: &BackendName, tool: &ToolName) -> Option<ScopeName> {
        let registered = self.registry.tool(backend, tool)?;
        if !matches!(
            registered.effect(),
            tatarus_core::Effect::ReadOnly | tatarus_core::Effect::Additive
        ) || registered.action_classes().is_high_impact()
        {
            return None;
        }
        self.registry
            .scope_of_at(backend, tool, self.clock.now())
            .cloned()
    }
}

/// The largest certificate [`ForwardedActor`] accepts, in bytes of DER.
pub const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;

/// Why a [`ForwardedActor`] was not built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorError {
    /// The chain has no certificate.
    NoChain,
    /// The chain has more certificates than the Token Service reads.
    TooManyCertificates,
    /// A certificate is empty.
    EmptyCertificate,
    /// A certificate is larger than [`MAX_CERTIFICATE_BYTES`].
    CertificateTooLarge,
}

impl fmt::Display for ActorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoChain => "the chain has no certificate",
            Self::TooManyCertificates => "the chain has more certificates than the service reads",
            Self::EmptyCertificate => "a certificate in the chain is empty",
            Self::CertificateTooLarge => "a certificate in the chain is too large",
        })
    }
}

impl std::error::Error for ActorError {}

/// The agent the gateway exchanges for, with the X.509-SVID chain that proves it (ADR 0006).
///
/// A forwarding gateway's say-so is never what the actor is: the Token Service checks the chain
/// against its own trust bundle and holds the agent as the actor only if the chain proves exactly
/// this SPIFFE ID and pod. So the port cannot be built from a name alone. The adapter takes the
/// chain from the agent's own mutual TLS session at the proxy.
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardedActor {
    spiffe_id: SpiffeId,
    pod_uid: PodUid,
    chain: Vec<String>,
}

impl ForwardedActor {
    /// The agent `spiffe_id` on pod `pod_uid`, whose chain is `chain_der`, leaf first, each
    /// certificate DER encoded.
    ///
    /// # Errors
    /// [`ActorError`] when the chain is empty, longer than [`MAX_CHAIN_CERTIFICATES`], or holds an
    /// empty or oversized certificate.
    pub fn new<I>(spiffe_id: SpiffeId, pod_uid: PodUid, chain_der: I) -> Result<Self, ActorError>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut chain = Vec::new();
        for certificate in chain_der {
            let der = certificate.as_ref();
            if chain.len() >= MAX_CHAIN_CERTIFICATES {
                return Err(ActorError::TooManyCertificates);
            }
            if der.is_empty() {
                return Err(ActorError::EmptyCertificate);
            }
            if der.len() > MAX_CERTIFICATE_BYTES {
                return Err(ActorError::CertificateTooLarge);
            }
            chain.push(b64_encode(der));
        }
        if chain.is_empty() {
            return Err(ActorError::NoChain);
        }
        Ok(Self {
            spiffe_id,
            pod_uid,
            chain,
        })
    }

    /// The agent's SPIFFE ID.
    #[must_use]
    pub const fn spiffe_id(&self) -> &SpiffeId {
        &self.spiffe_id
    }

    /// The agent's pod instance.
    #[must_use]
    pub const fn pod_uid(&self) -> &PodUid {
        &self.pod_uid
    }
}

impl fmt::Debug for ForwardedActor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardedActor")
            .field("spiffe_id", &self.spiffe_id)
            .field("pod_uid", &self.pod_uid)
            .field("certificates", &self.chain.len())
            .finish()
    }
}

/// What the key a token is bound to was supposed to be, and was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindingFault {
    /// The token is for another resource than the one the call goes to.
    Audience,
    /// The token belongs to another delegation tree than the call's.
    Tree,
    /// The token is bound to another key than the gateway's egress certificate, or to a key of a
    /// kind the gateway does not present.
    Key,
}

/// Why a [`TokenServicePort`] did not return a credential.
///
/// The request path can be told only "unavailable", "deadline" or "malformed". This keeps the
/// true reason for the receipt and the log.
#[derive(Debug)]
#[non_exhaustive]
pub enum ExchangeFailure {
    /// The port was asked for a second exchange. A port serves one call.
    SecondAttempt,
    /// The call carries no verified token to exchange. A person's first call opens a tree at the
    /// root endpoint, which is not this path.
    NoSubjectToken,
    /// No matching quorum acknowledgement, or another consumer took the exchange.
    NoFacts,
    /// The caller the proxy authenticated at gate 1 is not the agent the adapter forwards.
    ActorMismatch,
    /// The operation, actor, tree, subject, destination, target or request
    /// does not match the approved and recorded call.
    FactsMismatch,
    /// The audience is not a backend this port exchanges for, or the tool has no scope in force.
    NotExchangeable,
    /// High-impact action classes are outside the pilot exchange profile.
    HighImpactNotServed,
    /// The Token Service call failed. The refusal or fault is the service's.
    Service(CallError),
    /// The service issued a token, and it is not the one asked for.
    Binding(BindingFault),
    /// The token could not be made into a credential.
    Credential,
    /// The service did not answer inside the port's wait. A token it minted afterwards is dropped
    /// and wiped, and its mint record stands.
    NoAnswer,
}

/// The Envoy adapter's token-exchange port over the Token Service.
///
/// One port serves one call. It asks for one token, for the backend and tool the Engine resolved,
/// as the agent the gateway forwards for, and returns it as a credential bound to what the service
/// says it is bound to (the audience, the tree and the key). `process_ext_proc_request` compares
/// those with what the call needs and refuses a credential that differs, so the port must pass the
/// service's own answer through and never the values it asked for.
///
/// Each exchange binds the operation, the acknowledged intent and the final bytes. A
/// signed annotation must additionally have current reversal evidence, an approved precondition,
/// and the agent's request-bound proof. The port refuses agent delegation and high-impact
/// classes, and accepts no fallback to a read for a write.
///
/// The request path is synchronous and the client is not. The port runs the call on the runtime it
/// is given and blocks its own thread for at most `wait`. Run the request path on a thread that
/// may block, such as one from [`tokio::task::spawn_blocking`]. Called on a runtime worker that
/// the call needs, it still fails closed: the wait ends and the call is refused.
pub struct TokenServicePort<R> {
    client: TokenServiceClient,
    routes: R,
    runtime: Handle,
    deadline: Duration,
    wait: Duration,
    facts: FactsSlot,
    actor: ForwardedActor,
    egress: Option<ForwardedActor>,
    failure: Option<ExchangeFailure>,
    asked: bool,
}

/// How long the port waits beyond the client's deadline for the client's own answer.
const WAIT_GRACE: Duration = Duration::from_millis(100);

impl<R> fmt::Debug for TokenServicePort<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenServicePort")
            .field("deadline", &self.deadline)
            .field("actor", &self.actor)
            .field("egress", &self.egress)
            .field("failure", &self.failure)
            .field("asked", &self.asked)
            .finish_non_exhaustive()
    }
}

impl<R: ExchangeRoutes> TokenServicePort<R> {
    /// A port for one call.
    ///
    /// `deadline` is how long the Token Service call may take (ADR 0015 gives 250 ms), and the
    /// request path blocks for a little longer than that, so that the client's own deadline is
    /// what normally ends the call. `facts` is the slot the call's Engine port fills, and `actor`
    /// is the agent whose call this is.
    #[must_use]
    pub fn new(
        client: TokenServiceClient,
        routes: R,
        runtime: Handle,
        deadline: Duration,
        facts: FactsSlot,
        actor: ForwardedActor,
    ) -> Self {
        Self {
            client,
            routes,
            runtime,
            deadline,
            wait: deadline.saturating_add(WAIT_GRACE),
            facts,
            actor,
            egress: None,
            failure: None,
            asked: false,
        }
    }

    /// Bind the exchanged token's `cnf` (`x5t#S256`) to a separately attested egress
    /// forwarding gateway certificate chain while authenticating to the Token Service
    /// under this process's own distinct workload SVID (no cross-pod private key sharing).
    #[must_use]
    pub fn with_egress_binding(mut self, egress: ForwardedActor) -> Self {
        self.egress = Some(egress);
        self
    }

    /// Why the port refused, where it did.
    pub fn take_failure(&mut self) -> Option<ExchangeFailure> {
        self.failure.take()
    }

    fn refuse(&mut self, failure: ExchangeFailure) -> PortFailure {
        let told = told(&failure);
        self.failure = Some(failure);
        told
    }

    /// The request the service is asked, from what the request path and the Engine agree on.
    fn ask(&self, request: &TokenExchangeRequest<'_>) -> Result<ExchangeBody, ExchangeFailure> {
        let (Some(subject_token), Some(verified)) = (request.subject_token, request.token) else {
            return Err(ExchangeFailure::NoSubjectToken);
        };
        let Some(facts) = self.facts.take_exchange_for(request.operation) else {
            return Err(ExchangeFailure::NoFacts);
        };
        // The agent the service is told is the agent gate 1 authenticated, on the pod it did, and
        // nobody else: a chain is proof of an identity, and it must be the caller's.
        let Some(Caller::Workload {
            id,
            instance: Some(pod),
        }) = request.caller
        else {
            return Err(ExchangeFailure::ActorMismatch);
        };
        if *id != self.actor.spiffe_id || *pod != self.actor.pod_uid {
            return Err(ExchangeFailure::ActorMismatch);
        }
        // The credential is minted for the destination the Registry gave the route, which the
        // request path already compared with the binding. The Engine's facts must name that
        // destination, and the backend the Registry binds it to.
        if facts.target != *request.audience {
            return Err(ExchangeFailure::FactsMismatch);
        }
        let write = request.target.effect.is_write();
        if request.target.kind != TargetKind::Tool
            || (write
                && (request.target.effect != tatarus_core::Effect::Additive
                    || facts.approval_h.is_none()
                    || facts.proof.as_ref().is_none_or(String::is_empty)))
            || (!write && (facts.approval_h.is_some() || facts.proof.is_some()))
        {
            return Err(ExchangeFailure::NotExchangeable);
        }
        if request.target.classes.is_high_impact() {
            return Err(ExchangeFailure::HighImpactNotServed);
        }
        if facts.digest != *request.request_digest
            || facts.policy_version != Some(request.policy_version)
            || facts.registry_version != request.registry_version
            || facts.resolved != *request.target
            || facts.actor != *id
            || facts.txn != verified.txn
            || facts.subject != verified.subject
        {
            return Err(ExchangeFailure::FactsMismatch);
        }
        let backend = self
            .routes
            .backend_of(request.audience)
            .ok_or(ExchangeFailure::NotExchangeable)?;
        if backend != facts.backend {
            return Err(ExchangeFailure::FactsMismatch);
        }
        let scope = match request.target.effect {
            tatarus_core::Effect::ReadOnly => {
                self.routes.scope_of(&backend, &facts.tool).filter(|scope| {
                    facts.tool.as_str() != "annotate_record" && scope.as_str() != "records:write"
                })
            }
            tatarus_core::Effect::Additive if facts.tool.as_str() == "annotate_record" => self
                .routes
                .annotation_scope(&backend, &facts.tool, request)
                .filter(|scope| scope.as_str() == "records:write"),
            tatarus_core::Effect::Additive => self
                .routes
                .reversible_write_scope(&backend, &facts.tool, request)
                .filter(|scope| {
                    scope.as_str() != "records:write"
                        && self
                            .routes
                            .registered_tool_scope(&backend, &facts.tool)
                            .as_ref()
                            == Some(scope)
                }),
            tatarus_core::Effect::Destructive => None,
        }
        .ok_or(ExchangeFailure::NotExchangeable)?;
        let proof = facts
            .proof
            .map(|compact_proof| tatarus_token_api::wire::ProofBody {
                compact_proof,
                method: "POST".to_owned(),
                body: tatarus_crypto::b64url_encode(&facts.body),
            });
        Ok(ExchangeBody {
            grant_type: TOKEN_EXCHANGE_GRANT.to_owned(),
            subject_token: subject_token.expose().to_owned(),
            subject_token_type: ACCESS_TOKEN_TYPE.to_owned(),
            requested_token_type: None,
            audience: backend,
            tool: Some(facts.tool),
            scope: BTreeSet::from([scope]),
            operation: Some(OperationBody {
                operation_id: request.operation.clone(),
                request_digest: facts.digest,
                intent_digest: Some(facts.intent_digest.ok_or(ExchangeFailure::NoFacts)?),
            }),
            canonical_request: facts
                .approval_h
                .map(|_| tatarus_crypto::b64url_encode(&facts.body)),
            actor: Some(ActorBody {
                spiffe_id: self.actor.spiffe_id.clone(),
                pod_uid: self.actor.pod_uid.clone(),
                certificate_chain: self.actor.chain.clone(),
                proof,
            }),
            egress: self.egress.as_ref().map(|egress| EgressBody {
                spiffe_id: egress.spiffe_id.clone(),
                pod_uid: egress.pod_uid.clone(),
                certificate_chain: egress.chain.clone(),
            }),
        })
    }

    /// Runs the call on the runtime and waits for it.
    fn call(&self, body: ExchangeBody) -> Result<Issued, ExchangeFailure> {
        let client = self.client.clone();
        let now = Instant::now();
        let deadline = now.checked_add(self.deadline).unwrap_or(now);
        let outcome = run_within(
            &self.runtime,
            self.wait,
            async move { client.exchange(&body, deadline).await },
            // Nobody is waiting for this token. Dropping the result wipes it, and the mint
            // record the service wrote stands as the evidence that it was made.
            |late: Result<Issued, CallError>| async move { drop(late) },
        );
        match outcome {
            Some(Ok(issued)) => Ok(issued),
            Some(Err(error)) => Err(ExchangeFailure::Service(error)),
            None => Err(ExchangeFailure::NoAnswer),
        }
    }
}

/// What the request path is told. Its answer has three values, so a denial the service made
/// (a revoked tree, a caller it does not know, a scope it will not give) is `Malformed`, which is
/// a refusal and not an invitation to retry, and only an outage or a throttle is `Unavailable`.
fn told(failure: &ExchangeFailure) -> PortFailure {
    match failure {
        ExchangeFailure::Service(error) => match error {
            CallError::Refused(refusal) if refusal.reason.carries_retry_after() => {
                PortFailure::Unavailable
            }
            // A server error that is not a refusal comes from the infrastructure between the two
            // (a proxy, a mesh) and not from the service: an outage.
            CallError::Protocol(AnswerFault::Status(code)) if *code >= 500 => {
                PortFailure::Unavailable
            }
            CallError::Refused(_) | CallError::Protocol(_) | CallError::Unencodable => {
                PortFailure::Malformed
            }
            CallError::NotSent(_) | CallError::Unknown(_) | CallError::Incomplete => {
                PortFailure::Unavailable
            }
            CallError::Deadline => PortFailure::DeadlineExceeded,
        },
        ExchangeFailure::NoAnswer => PortFailure::DeadlineExceeded,
        ExchangeFailure::SecondAttempt
        | ExchangeFailure::NoSubjectToken
        | ExchangeFailure::NoFacts
        | ExchangeFailure::ActorMismatch
        | ExchangeFailure::FactsMismatch
        | ExchangeFailure::NotExchangeable
        | ExchangeFailure::HighImpactNotServed
        | ExchangeFailure::Binding(_)
        | ExchangeFailure::Credential => PortFailure::Malformed,
    }
}

impl<R: ExchangeRoutes> TokenExchangePort for TokenServicePort<R> {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        // One call, one token. A second request is not this call's.
        if std::mem::replace(&mut self.asked, true) {
            return Err(self.refuse(ExchangeFailure::SecondAttempt));
        }
        let body = match self.ask(request) {
            Ok(body) => body,
            Err(failure) => return Err(self.refuse(failure)),
        };
        let issued = match self.call(body) {
            Ok(issued) => issued,
            Err(failure) => return Err(self.refuse(failure)),
        };
        // The request path compares what the credential says it is bound to with what the call
        // needs, and the answer is the service's own, so these checks name the fault precisely
        // and do not stand in for that one.
        if issued.audience != *request.audience {
            return Err(self.refuse(ExchangeFailure::Binding(BindingFault::Audience)));
        }
        if request.token.map(|facts| &facts.txn) != Some(&issued.txn) {
            return Err(self.refuse(ExchangeFailure::Binding(BindingFault::Tree)));
        }
        let ConfirmationBody::X5tS256(key) = issued.cnf else {
            return Err(self.refuse(ExchangeFailure::Binding(BindingFault::Key)));
        };
        let key: Sha256Digest = key;
        if key != *request.sender_cnf_thumbprint {
            return Err(self.refuse(ExchangeFailure::Binding(BindingFault::Key)));
        }
        let credential = ExchangedCredential::bound(
            issued.token(),
            issued.audience.clone(),
            Some(issued.txn.clone()),
            key,
        );
        match credential {
            Ok(credential) => Ok(credential),
            Err(_) => Err(self.refuse(ExchangeFailure::Credential)),
        }
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{Reason, Refusal, Stage};
    use tatarus_net::{AfterSendError, ClientError};

    use super::*;

    fn agent() -> SpiffeId {
        SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/specialist").unwrap()
    }

    fn pod() -> PodUid {
        PodUid::parse("pod-00000000-0000-4000-8000-000000000002").unwrap()
    }

    #[test]
    fn a_chain_is_one_to_four_certificates_of_bounded_size() {
        let one = ForwardedActor::new(agent(), pod(), [vec![1_u8; 10]]).unwrap();
        assert_eq!(one.spiffe_id(), &agent());
        assert_eq!(one.pod_uid(), &pod());
        assert!(ForwardedActor::new(agent(), pod(), vec![vec![1_u8; 10]; 4]).is_ok());

        let none: [Vec<u8>; 0] = [];
        assert_eq!(
            ForwardedActor::new(agent(), pod(), none).unwrap_err(),
            ActorError::NoChain
        );
        assert_eq!(
            ForwardedActor::new(agent(), pod(), vec![vec![1_u8; 10]; 5]).unwrap_err(),
            ActorError::TooManyCertificates
        );
        assert_eq!(
            ForwardedActor::new(agent(), pod(), [vec![1_u8; 10], Vec::new()]).unwrap_err(),
            ActorError::EmptyCertificate
        );
        assert_eq!(
            ForwardedActor::new(agent(), pod(), [vec![1_u8; MAX_CERTIFICATE_BYTES + 1]])
                .unwrap_err(),
            ActorError::CertificateTooLarge
        );
        assert!(ForwardedActor::new(agent(), pod(), [vec![1_u8; MAX_CERTIFICATE_BYTES]]).is_ok());
    }

    #[test]
    fn a_chain_is_sent_as_standard_base64_and_is_not_printed() {
        let actor = ForwardedActor::new(agent(), pod(), [vec![0xFB_u8, 0xFF, 0xFE]]).unwrap();
        // The service reads standard base64 with padding (`+/=`), not the URL alphabet.
        assert_eq!(actor.chain, vec!["+//+".to_owned()]);
        let shown = format!("{actor:?}");
        assert!(!shown.contains("+//+"), "{shown}");
        assert!(shown.contains("certificates"));
    }

    fn refused(reason: Reason) -> ExchangeFailure {
        ExchangeFailure::Service(CallError::Refused(Refusal::new(reason, Stage::Dispatch)))
    }

    #[test]
    fn an_outage_or_a_throttle_may_be_retried_and_a_denial_may_not() {
        // A refusal for a reason that invites a retry is told as unavailable, and one that does
        // not is told as malformed, which the request path answers with a refusal and no
        // `Retry-After`. The request path has no value for "denied", so this is as close as it
        // gets; the true reason stays in `take_failure`.
        for reason in [
            Reason::StaleFreshness,
            Reason::RecordUnavailable,
            Reason::DependencyUnavailable,
            Reason::RateLimited,
        ] {
            assert!(reason.carries_retry_after(), "{reason:?}");
            assert_eq!(
                told(&refused(reason)),
                PortFailure::Unavailable,
                "{reason:?}"
            );
        }
        for reason in [
            Reason::RouteForbidden,
            Reason::Revoked,
            Reason::Unauthenticated,
            Reason::ProofRequired,
            Reason::PolicyDenied,
            Reason::TreeExpired,
        ] {
            assert!(!reason.carries_retry_after(), "{reason:?}");
            assert_eq!(told(&refused(reason)), PortFailure::Malformed, "{reason:?}");
        }
    }

    #[test]
    fn a_transport_failure_is_unavailable_a_late_answer_is_a_deadline_and_a_bad_answer_is_malformed()
     {
        let service = |error| ExchangeFailure::Service(error);
        assert_eq!(
            told(&service(CallError::NotSent(
                ClientError::DeadlineBeforeSend
            ))),
            PortFailure::Unavailable
        );
        assert_eq!(
            told(&service(CallError::Unknown(ClientError::AfterSend(
                AfterSendError::Deadline
            )))),
            PortFailure::Unavailable
        );
        assert_eq!(
            told(&service(CallError::Incomplete)),
            PortFailure::Unavailable
        );
        assert_eq!(
            told(&service(CallError::Deadline)),
            PortFailure::DeadlineExceeded
        );
        assert_eq!(
            told(&ExchangeFailure::NoAnswer),
            PortFailure::DeadlineExceeded
        );
        for fault in [
            AnswerFault::ContentType,
            AnswerFault::Body,
            AnswerFault::TokenShape,
            AnswerFault::Scope,
            AnswerFault::RefusalStatus,
            AnswerFault::Status(404),
        ] {
            assert_eq!(
                told(&service(CallError::Protocol(fault))),
                PortFailure::Malformed,
                "{fault:?}"
            );
        }
        assert_eq!(
            told(&service(CallError::Unencodable)),
            PortFailure::Malformed
        );
        // An error page from a proxy in front of the service is an outage, not a bad answer.
        assert_eq!(
            told(&service(CallError::Protocol(AnswerFault::Status(502)))),
            PortFailure::Unavailable
        );
    }

    #[test]
    fn a_failure_of_the_call_itself_is_never_told_as_an_outage() {
        for failure in [
            ExchangeFailure::SecondAttempt,
            ExchangeFailure::NoSubjectToken,
            ExchangeFailure::NoFacts,
            ExchangeFailure::ActorMismatch,
            ExchangeFailure::FactsMismatch,
            ExchangeFailure::NotExchangeable,
            ExchangeFailure::HighImpactNotServed,
            ExchangeFailure::Binding(BindingFault::Audience),
            ExchangeFailure::Binding(BindingFault::Tree),
            ExchangeFailure::Binding(BindingFault::Key),
            ExchangeFailure::Credential,
        ] {
            assert_eq!(told(&failure), PortFailure::Malformed, "{failure:?}");
        }
    }
}
