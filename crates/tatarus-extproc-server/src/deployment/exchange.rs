//! Gate 7: the token exchange of each call, against the Token Service.
//!
//! The processing server is the forwarding gateway of ADR 0006. A call's
//! agent presented its delegation token to Envoy, whose audience is the
//! agent's own resource; gate 2 verified it. At gate 7 the server asks the
//! Token Service for a token for the route's backend, as that agent, and
//! sends nothing on until it has one.
//!
//! The deployment asks an [`ExchangeSource`] for one port per call.
//! [`TokenServiceExchange`] gives a [`TokenServicePort`] that asks the Token
//! Service's exchange endpoint over mutual TLS (`tatarus-token-api`,
//! ADR 0015) for one token, for the backend and tool the Engine resolved and
//! the scope the Registry gives that tool, as the agent whose certificate
//! Envoy forwarded. The Token Service checks that certificate against its
//! own trust bundle for exactly the agent and pod gate 1 saw, so the server
//! cannot name an agent it holds no certificate for.
//!
//! # Whose key the token is bound to
//!
//! The Token Service binds the token (`cnf`) to the certificate its caller
//! presented. The backend accepts the token only from a connection that
//! presents that same certificate, and that connection is Envoy's upstream
//! TLS. [`ExchangeSource::sender_key`] is the thumbprint of the identity this
//! exchange client presents now. The processing server passes its sender
//! identity, which is a different key pair and workload from its listener
//! certificate when the sender files are configured. The paired file sources
//! preserve that distinction across replacement of either installed identity.
//! Operators must issue fresh keys; this is not historical key-role custody
//! enforcement across restarts. The request path refuses
//! a credential bound to anything else. When the sender certificate rotates,
//! a call whose exchange straddles the rotation is refused, not sent with a
//! token the backend would refuse.
//!
//! # What is refused here, before the Token Service is asked
//!
//! - A call whose caller forwarded no certificate, or one that names no pod:
//!   the Token Service holds an agent by its pod (`RMP-029`).
//! - Agent delegations, high-impact classes, tools without a registered scope
//!   and writes outside the approved additive profile.

use std::fmt;
use std::sync::Arc;

use super::release::GatewayReleaseAuthority;
use std::time::Duration;

use tatarus_core::{Clock, Sha256Digest, SpiffeId};
use tatarus_envoy::{ExchangedCredential, TokenExchangePort, TokenExchangeRequest};
use tatarus_extproc::{FactsSlot, ForwardedActor, RegistryRoutes, TokenServicePort};
use tatarus_net::{Address, Client, IdentitySource};
use tatarus_pep::{Port, PortFailure};
use tatarus_token_api::TokenServiceClient;
use tokio::runtime::Handle;

use super::TrustState;
use super::egress_cert::EgressCertificateSource;
use crate::peer::PresentedPeer;

/// What a call's exchange port is made from.
#[derive(Clone, Copy)]
pub struct CallExchange<'a> {
    /// The trust the call started with: its route, backend and tools are
    /// read from this Registry and no other.
    pub trust: &'a Arc<TrustState>,
    /// Where the call's Engine port leaves the facts of the operation.
    pub facts: &'a FactsSlot,
    /// The workload whose certificate Envoy forwarded, if any.
    pub peer: Option<&'a PresentedPeer>,
}

/// Where a deployment's calls get their token exchange.
pub trait ExchangeSource: Send + Sync + 'static {
    /// The exchange port of one call.
    type Port: TokenExchangePort + Send + 'static;

    /// The thumbprint of the certificate the exchanged credential must be
    /// bound to now: the one the backend will see on Envoy's connection.
    fn sender_key(&self) -> Sha256Digest;

    /// The exchange port for one call.
    fn port(&self, call: CallExchange<'_>) -> Self::Port;

    /// Whether this source holds the signed task that a write credential for
    /// `annotate_record` needs. Without one the exchange refuses that write, so
    /// the write authority opens no ceremony for it. There is no default: a
    /// source that wraps another answers for the one it wraps.
    fn carries_annotation_task(&self) -> bool;

    /// The vault release authority this source verifies, when it brokers credentials.
    fn release_authority(&self) -> Option<Arc<GatewayReleaseAuthority>> {
        None
    }

    /// Verifies that every backend bound by this exchange exists in `registry`.
    fn check_registry(
        &self,
        _registry: &tatarus_registry::Registry,
    ) -> Result<(), tatarus_core::BackendName> {
        Ok(())
    }
}

/// The Token Service's exchange endpoint, for each call.
pub struct TokenServiceExchange {
    annotation: Option<Arc<tatarus_token_service::annotation::AnnotationGrant>>,
    reversible_writes: bool,
    egress: Option<Arc<EgressCertificateSource>>,
    client: TokenServiceClient,
    identity: Arc<IdentitySource>,
    runtime: Handle,
    deadline: Duration,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for TokenServiceExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenServiceExchange")
            .field("deadline", &self.deadline)
            .field("reversible_writes", &self.reversible_writes)
            .field("keyless_egress_binding", &self.egress.is_some())
            .finish_non_exhaustive()
    }
}

impl TokenServiceExchange {
    /// Require the independent, signed first-party task before asking for a write credential.
    #[must_use]
    pub fn with_annotation(
        mut self,
        grant: Arc<tatarus_token_service::annotation::AnnotationGrant>,
    ) -> Self {
        self.annotation = Some(grant);
        self
    }

    /// Opt in to exchanging approval-bound credentials for Registry-assured
    /// reversible additive writes when the processor's write-authority control
    /// plane is enabled. Disabled by default.
    #[must_use]
    pub const fn with_reversible_writes(mut self, enabled: bool) -> Self {
        self.reversible_writes = enabled;
        self
    }

    /// Bind exchanged tokens (`cnf.x5t#S256`) to a distinct egress gateway's
    /// **public** X.509-SVID certificate chain without mounting its private key
    /// inside this processor.
    ///
    /// This server still authenticates to the Token Service under its own
    /// `identity`; the Token Service independently verifies both workload
    /// identities (the connecting processor and the presented egress chain)
    /// against its trust bundle, entry catalog, and revocation replica.
    #[must_use]
    pub fn with_egress_certificate(mut self, egress: Arc<EgressCertificateSource>) -> Self {
        self.egress = Some(egress);
        self
    }

    /// The Token Service at `address`, which must prove `service`, asked as
    /// `identity` with `deadline` for each call.
    ///
    /// The client is made here from `identity`, so when no separate public
    /// egress certificate is configured the certificate the Token Service binds
    /// a token to is the one [`ExchangeSource::sender_key`] names: no caller
    /// can pair a client with another identity's key.
    /// `runtime` runs the call while the request path's thread waits.
    #[must_use]
    pub fn new(
        identity: Arc<IdentitySource>,
        address: Address,
        service: SpiffeId,
        runtime: Handle,
        deadline: Duration,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let client = TokenServiceClient::new(Client::new(identity.clone()), address, service);
        Self {
            annotation: None,
            reversible_writes: false,
            egress: None,
            client,
            identity,
            runtime,
            deadline,
            clock,
        }
    }
}

impl ExchangeSource for TokenServiceExchange {
    type Port = ServicePort;

    fn sender_key(&self) -> Sha256Digest {
        if let Some(egress) = &self.egress {
            *egress.current().thumbprint()
        } else {
            *self.identity.current().certificate_thumbprint()
        }
    }

    fn carries_annotation_task(&self) -> bool {
        self.annotation.is_some()
    }

    fn port(&self, call: CallExchange<'_>) -> ServicePort {
        let Some(peer) = call.peer else {
            return ServicePort::NoActor;
        };
        let Some(pod) = peer.pod_uid() else {
            return ServicePort::NoActor;
        };
        let Ok(actor) =
            ForwardedActor::new(peer.spiffe_id().clone(), pod.clone(), [peer.leaf_der()])
        else {
            return ServicePort::NoActor;
        };
        let mut routes = RegistryRoutes::new(call.trust.registry.clone(), self.clock.clone())
            .with_reversible_writes(self.reversible_writes);
        if let Some(grant) = &self.annotation {
            routes = routes.with_annotation(grant.clone());
        }
        let mut port = TokenServicePort::new(
            self.client.clone(),
            routes,
            self.runtime.clone(),
            self.deadline,
            call.facts.clone(),
            actor,
        );
        if let Some(egress) = &self.egress {
            port = port.with_egress_binding(egress.current().as_forwarded_actor());
        }
        ServicePort::Ask(Box::new(port))
    }
}

/// One call's exchange.
pub enum ServicePort {
    /// Ask the Token Service.
    Ask(Box<TokenServicePort<RegistryRoutes>>),
    /// Envoy forwarded no certificate for the call, or one that names no
    /// pod or is too large to forward, so there is no agent to exchange
    /// for. Gate 2 already refuses such a call; this is the port's own
    /// refusal, so that no exchange is ever asked without an actor.
    NoActor,
}

impl fmt::Debug for ServicePort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ask(port) => f.debug_tuple("Ask").field(port).finish(),
            Self::NoActor => f.write_str("NoActor"),
        }
    }
}

impl TokenExchangePort for ServicePort {
    fn exchange(&mut self, request: &TokenExchangeRequest<'_>) -> Port<ExchangedCredential> {
        match self {
            Self::Ask(port) => {
                let answer = port.exchange(request);
                // The request path can say only "unavailable", "deadline" or
                // "malformed"; the true reason is kept for the operator.
                if let Some(failure) = port.take_failure() {
                    tracing::warn!(
                        trace_id = %request.trace_id,
                        ?failure,
                        "the token exchange was refused"
                    );
                }
                answer
            }
            Self::NoActor => {
                tracing::warn!(
                    trace_id = %request.trace_id,
                    "no token exchange: no forwarded certificate names the agent's pod"
                );
                Err(PortFailure::Malformed)
            }
        }
    }
}
