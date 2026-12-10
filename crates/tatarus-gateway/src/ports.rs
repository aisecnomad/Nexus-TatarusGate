//! What the gateway asks of the rest of the platform.
//!
//! The decision itself is `tatarus-envoy`'s and `tatarus-pep`'s: the gateway
//! hands them a [`tatarus_pep::Ports`] value per request, built over the
//! [`Backends`] here. Each backend is a trait so the binary can wire the
//! platform's crates ([`crate::adapters`]) and a test can wire scripted ones;
//! every method is synchronous because the decision runs on a blocking
//! thread, and every method answers with [`Port`] so a backend that is down,
//! late or gives an unusable answer is refused by the gate that asked, never
//! guessed around.
//!
//! The caller is the exception: gate 1 names it only from a certificate
//! chain `tatarus-net` verified ([`CallerVerifier`]), and the
//! [`PeerIdentity`] that results is the one value every later gate reads the
//! caller from: the token's `cnf` at gate 2, the revocation selectors at
//! gates 2 and 7, and the actor the Token Service is told of at gate 7.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustls::pki_types::CertificateDer;
use tatarus_core::{
    BackendName, Namespace, OperationId, Outcome, Refusal, ResourceUri, RouteId, ScopeName,
    Sha256Digest, ToolName, TraceId,
};
use tatarus_envoy::{ExchangedCredential, TokenExchangeRequest};
use tatarus_net::PeerIdentity;
use tatarus_pep::{
    AdmissionAnswer, Caller, IntentSeq, Pending, Port, Reservation, Target, TokenAnswer, TokenFacts,
};
use tatarus_revocation::RevocationView;

/// What the signed Registry says about the route a call arrived on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteFacts {
    /// The route.
    pub route: RouteId,
    /// The namespace that owns the route.
    pub namespace: Namespace,
    /// The backend the route is bound to.
    pub backend: BackendName,
    /// The backend's canonical audience (`aud`) for exchanged credentials.
    pub audience: ResourceUri,
}

/// What the signed Registry says about one tool of a route's backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFacts {
    /// The tool.
    pub name: ToolName,
    /// Kind, action classes and effect, as the Registry records them.
    pub target: Target,
    /// The scope a caller needs to call the tool.
    pub scope: ScopeName,
    /// The digest pinning the tool's approved definition.
    pub pin: Sha256Digest,
}

/// The Registry, as the gateway reads it.
pub trait Catalog: Send + Sync {
    /// The facts of `route`, or `None` when the Registry has no such route
    /// or its backend has no audience.
    fn route(&self, route: &RouteId) -> Option<RouteFacts>;

    /// The facts of `tool` on the backend of `route`, or `None` when the
    /// Registry does not list it.
    fn tool(&self, route: &RouteFacts, tool: &ToolName) -> Option<ToolFacts>;
}

/// A verified delegation token: the facts gate 2 hands on, and the hop
/// budget the token carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    /// The verified `txn`, subject and session facts.
    pub facts: TokenFacts,
    /// The token's remaining hop budget.
    pub hops_left: u8,
    /// The scope the token grants.
    pub scope: BTreeSet<ScopeName>,
}

/// The answer of a [`TokenVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenCheck {
    /// The token is valid for this caller.
    Valid(VerifiedToken),
    /// Any other gate 2 answer ([`TokenAnswer::Invalid`],
    /// [`TokenAnswer::ProofRequired`] or [`TokenAnswer::TreeExpired`]).
    Refused(TokenAnswer),
}

/// Gate 1: who the caller is, from the client certificate chain Envoy
/// forwarded ([`crate::forwarded`]).
///
/// The answer is a [`PeerIdentity`], which only `tatarus-net` can make, and
/// only for a chain it verified itself: Envoy's word is never the caller's
/// identity. It is asked on every `ext_authz` check and again on every
/// `ext_proc` body, so a certificate that expires or is put on the deny
/// list between the two is refused at the second.
pub trait CallerVerifier: Send + Sync {
    /// The workload `chain` (leaf first) proves now, with its pod instance,
    /// or `None` when it proves none.
    fn verify(&self, chain: &[CertificateDer<'_>]) -> Option<PeerIdentity>;
}

/// Gate 2: verifies the delegation token a caller presented.
pub trait TokenVerifier: Send + Sync {
    /// Verifies `presented` (a compact token, never logged) for `caller`,
    /// whose verified leaf certificate (the one [`CallerVerifier`] named the
    /// caller by) has SHA-256 thumbprint `certificate`.
    fn verify(
        &self,
        presented: &str,
        caller: Option<&Caller>,
        certificate: Option<&Sha256Digest>,
    ) -> Port<TokenCheck>;
}

/// What a revocation lookup is about.
#[derive(Debug, Clone, Copy)]
pub struct RevocationQuery<'a> {
    /// The verified caller, if any.
    pub caller: Option<&'a Caller>,
    /// The verified token facts, if any.
    pub token: Option<&'a TokenFacts>,
    /// The route's backend, when the route is known.
    pub backend: Option<&'a BackendName>,
    /// The tool called, when the body has been read.
    pub tool: Option<&'a ToolName>,
}

/// Gates 2 and 6: the node's copy of the revocation list.
pub trait RevocationSource: Send + Sync {
    /// Whether anything `query` names is listed, and how fresh the copy is.
    fn view(&self, query: &RevocationQuery<'_>) -> Port<RevocationView>;
}

/// One `tools/call` as the Engine is asked about it.
#[derive(Debug, Clone, Copy)]
pub struct DecisionRequest<'a> {
    /// The call's trace.
    pub trace_id: &'a TraceId,
    /// The verified caller, if any.
    pub caller: Option<&'a Caller>,
    /// The verified token facts, if any.
    pub token: Option<&'a TokenFacts>,
    /// The verified token's hop budget and scope, if a token was verified.
    pub verified: Option<&'a VerifiedToken>,
    /// The route the call arrived on.
    pub route: &'a RouteFacts,
    /// The tool called.
    pub tool: &'a ToolFacts,
    /// The call's `arguments`, as canonical JSON.
    pub arguments_json: &'a [u8],
    /// The SHA-256 digest of the request body the decision covers.
    pub body_digest: &'a Sha256Digest,
}

/// The Engine's decision on one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Allowed, under `operation`.
    Allow {
        /// The operation the Engine opened.
        operation: OperationId,
    },
    /// Refused.
    Refuse(Refusal),
    /// Held for approval.
    Pause(Pending),
}

/// Gates 4 to 7: the Engine.
pub trait PolicyEngine: Send + Sync {
    /// Decides `request`.
    fn decide(&self, request: &DecisionRequest<'_>) -> Port<Decision>;

    /// Closes `operation` with `outcome` once the call has ended, releasing
    /// what the Engine reserved for it. The default does nothing.
    fn close(&self, operation: &OperationId, outcome: Outcome) {
        let _ = (operation, outcome);
    }
}

/// The dispatch intent written before a credential is minted.
#[derive(Debug, Clone, Copy)]
pub struct IntentRecord<'a> {
    /// The operation the Engine opened.
    pub operation: &'a OperationId,
    /// The call's trace.
    pub trace_id: &'a TraceId,
    /// The route the call arrived on.
    pub route: &'a RouteFacts,
    /// The tool called.
    pub tool: &'a ToolFacts,
    /// The verified caller, if any.
    pub caller: Option<&'a Caller>,
    /// The verified token facts, if any.
    pub token: Option<&'a TokenFacts>,
    /// The SHA-256 digest of the exact bytes that will be forwarded.
    pub body_digest: &'a Sha256Digest,
}

/// The Receipt WAL: dispatch intents are durable before a call proceeds.
pub trait IntentLog: Send + Sync {
    /// Writes `intent` durably (on disk and synced) and answers the record's
    /// position. An answer other than `Ok` means the intent is not durable
    /// and the call must not proceed.
    fn record(&self, intent: &IntentRecord<'_>) -> Port<IntentSeq>;
}

/// One gate 7 token exchange, with the route facts the gateway resolved.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeContext<'a> {
    /// The binding fields `tatarus-envoy` asks the Token Service for.
    pub request: &'a TokenExchangeRequest<'a>,
    /// The caller's verified identity, the one gate 1 named
    /// `request.caller` from: the actor the exchange is made for.
    pub actor: Option<&'a PeerIdentity>,
    /// The route the call arrived on.
    pub route: &'a RouteFacts,
    /// The tool called.
    pub tool: &'a ToolFacts,
}

/// Gate 7: the Token Service.
pub trait CredentialExchange: Send + Sync {
    /// Exchanges the caller's token for a credential bound to the backend.
    fn exchange(&self, context: &ExchangeContext<'_>) -> Port<ExchangedCredential>;
}

/// Gate 3: the gateway's own admission control.
///
/// It bounds the calls the gateway holds open at once. Budget accounting is
/// the Engine's ([`PolicyEngine`]); this only keeps one gateway from taking
/// more work than it was sized for.
#[derive(Debug)]
pub struct Admission {
    in_flight: AtomicU64,
    max_in_flight: u64,
    next: AtomicU64,
}

impl Admission {
    /// Admission allowing `max_in_flight` calls at once.
    #[must_use]
    pub const fn new(max_in_flight: u64) -> Self {
        Self {
            in_flight: AtomicU64::new(0),
            max_in_flight,
            next: AtomicU64::new(1),
        }
    }

    /// Takes a slot, or answers [`AdmissionAnswer::Overloaded`].
    pub fn admit(self: &Arc<Self>) -> (AdmissionAnswer, Option<AdmissionSlot>) {
        let taken = self
            .in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max_in_flight).then(|| n.saturating_add(1))
            });
        if taken.is_err() {
            return (
                AdmissionAnswer::Overloaded {
                    retry_after_secs: Some(1),
                },
                None,
            );
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        (
            AdmissionAnswer::Admitted(Reservation(id)),
            Some(AdmissionSlot {
                admission: Arc::clone(self),
            }),
        )
    }

    /// Calls currently holding a slot.
    #[must_use]
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// A held admission slot, given back when dropped.
#[derive(Debug)]
pub struct AdmissionSlot {
    admission: Arc<Admission>,
}

impl Drop for AdmissionSlot {
    fn drop(&mut self) {
        // A slot exists only for a counted call, so this never goes below
        // zero.
        self.admission.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Everything the gateway's decisions are made with.
#[derive(Clone)]
pub struct Backends {
    /// Gate 1 caller verification.
    pub callers: Arc<dyn CallerVerifier>,
    /// The Registry.
    pub catalog: Arc<dyn Catalog>,
    /// Gate 2 token verification.
    pub tokens: Arc<dyn TokenVerifier>,
    /// The revocation copy.
    pub revocation: Arc<dyn RevocationSource>,
    /// The Engine.
    pub engine: Arc<dyn PolicyEngine>,
    /// The Receipt WAL.
    pub intents: Arc<dyn IntentLog>,
    /// The Token Service.
    pub exchange: Arc<dyn CredentialExchange>,
    /// Admission control.
    pub admission: Arc<Admission>,
}

impl std::fmt::Debug for Backends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backends")
            .field("in_flight", &self.admission.in_flight())
            .finish_non_exhaustive()
    }
}
