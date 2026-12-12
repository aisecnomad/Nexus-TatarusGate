//! A gateway built from the platform's own components.
//!
//! [`Deployment`] is the [`Gateway`] a Release 1a processing server runs:
//! the signed Registry names routes, backends, tools and agents; the Token
//! Service's working keys and the trust roots verify the credential a caller
//! presents; the revocation replica answers freshness; the Decision Engine
//! evaluates the platform floor and the team policy; the dispatch recorder
//! writes intents and outcomes to the write-ahead log. The server decides
//! nothing itself and this module adds no policy of its own: it only carries
//! each dependency's answer to the port that asks for it.
//!
//! # What a reload changes
//!
//! Trust (Registry, trust roots, working certificates) is replaced as a
//! whole with [`Deployment::replace_trust`]; a call in flight keeps the
//! trust it started with. The Decision Engine is replaced with
//! [`Deployment::replace_engine`]; its open operations are closed by the
//! calls that hold them, so a replaced engine is told about operations it did
//! not open and ignores them.
//!
//! # Release 1a limits, stated
//!
//! - Taint: no taint evidence reaches the gateway, so every call is
//!   evaluated with [`tatarus_core::TaintView::Unknown`], which the Engine treats as fully
//!   tainted. Policies that require an untainted tree deny.
//! - Approvals: there is no Approval Verifier, so no call carries approved
//!   rules and a policy hold is refused rather than paused.
//! - Zones: argument zones are derived against an empty literal index, so
//!   `arg_zones` carries no entries and policies that need one deny.
//! - Token exchange: a call to a tool on a plain backend that is not
//!   high-impact is exchanged at the Token Service; every other call is
//!   refused at gate 7. See [`TokenServiceExchange`].

mod exchange;
mod inventory;
mod limiter;
mod ports;
mod response;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tatarus_core::{
    Clock, OperationId, Outcome, ResourceUri, RouteId, SpiffeId, TrustDomain, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{HmacKey, Secret};
use tatarus_dispatch_record::{DispatchRecorder, OutcomeRecord};
use tatarus_engine::DecisionEngine;
use tatarus_envoy::ExchangeBinding;
use tatarus_extproc::{FactsSlot, WalIntentPort};
use tatarus_inspection::{ArgZoneIndex, WorkloadIsolation};
use tatarus_mcp::Implementation;
use tatarus_pep::{Budget, Orphan, Reservation, Target, TargetKind};
use tatarus_registry::Registry;
use tatarus_revocation_state::revocation::Replica;
use tatarus_trust::TrustRoots;
use tokio::runtime::Handle;

use crate::gateway::{CallParts, Gateway, RouteSettings};
use crate::peer::PresentedPeer;
pub use exchange::{CallExchange, ExchangeSource, ServicePort, TokenServiceExchange};
pub use inventory::{InventoryUnavailable, MtlsInventory, ToolInventory};
pub use limiter::{Limited, RouteLimiter};
pub use ports::RoutePorts;
pub use response::RouteResponse;

/// What a deployment is told once, at start.
#[derive(Debug, Clone)]
pub struct DeploymentConfig {
    /// The issuer URI the Token Service puts in `iss`.
    pub issuer: ResourceUri,
    /// The Token Service's own workload identity, which certifies the
    /// working keys that sign credentials.
    pub token_service: SpiffeId,
    /// The name of this gateway in `_meta` of forwarded calls.
    pub implementation: Implementation,
    /// How long Envoy may hold a body before it times out the stream; the
    /// call's deadline in its intent and the route's `message_timeout`.
    pub message_timeout: Duration,
    /// How long a call waits for the write-ahead log quorum.
    pub intent_wait: Duration,
    /// The budget units a call reserves before the Engine settles it.
    pub estimated_units: u64,
}

/// The signed state a deployment trusts, replaced as a whole on reload.
#[derive(Debug)]
pub struct TrustState {
    /// The signed Registry. Shared, so that a call's token exchange reads
    /// the same version as the call's other ports.
    pub registry: Arc<Registry>,
    /// The trust roots that signed the Registry, the working keys and the
    /// policy bundle.
    pub roots: TrustRoots,
    /// The Token Service's published working-key certificates.
    pub working_certificates: Vec<Envelope>,
}

/// Why a deployment could not be built.
#[derive(Debug, thiserror::Error)]
pub enum DeploymentError {
    /// The Registry was signed for another trust domain than the roots.
    #[error("the Registry's trust domain is not the trust roots'")]
    TrustDomain,
    /// The process has no randomness for the argument-zone key.
    #[error("no randomness for the argument-zone key: {0}")]
    Randomness(#[from] tatarus_crypto::RandomError),
}

/// What every call shares. Private: calls reach it through [`RoutePorts`].
pub(crate) struct Shared {
    config: DeploymentConfig,
    trust_domain: TrustDomain,
    tenant: String,
    trust: RwLock<Arc<TrustState>>,
    engine: Mutex<DecisionEngine>,
    replica: Arc<Mutex<Replica>>,
    recorder: DispatchRecorder,
    inventory: Arc<dyn ToolInventory>,
    limiter: Mutex<RouteLimiter>,
    zones: ArgZoneIndex,
    zone_key: HmacKey,
    clock: Arc<dyn Clock>,
    runtime: Handle,
}

impl Shared {
    pub(crate) fn config(&self) -> &DeploymentConfig {
        &self.config
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.tenant
    }

    pub(crate) fn trust(&self) -> Arc<TrustState> {
        // A poisoned lock still holds a consistent `Arc`: the writer swaps
        // the whole value.
        match self.trust.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub(crate) fn with_engine<T>(&self, f: impl FnOnce(&mut DecisionEngine) -> T) -> T {
        let mut guard = match self.engine.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut guard)
    }

    pub(crate) fn with_replica<T>(&self, f: impl FnOnce(&Replica) -> T) -> T {
        let guard = match self.replica.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&guard)
    }

    pub(crate) fn with_limiter<T>(&self, f: impl FnOnce(&mut RouteLimiter) -> T) -> T {
        let mut guard = match self.limiter.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut guard)
    }

    pub(crate) fn zones(&self) -> (&ArgZoneIndex, &HmacKey) {
        (&self.zones, &self.zone_key)
    }

    pub(crate) fn now(&self) -> UnixMillis {
        self.clock.now()
    }
}

/// The gateway of a Release 1a deployment.
pub struct Deployment<X: ExchangeSource> {
    shared: Arc<Shared>,
    exchange: X,
}

impl<X: ExchangeSource> std::fmt::Debug for Deployment<X> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deployment")
            .field("trust_domain", &self.shared.trust_domain)
            .finish_non_exhaustive()
    }
}

impl<X: ExchangeSource> Deployment<X> {
    /// Builds a deployment. `replica` is the revocation replica the
    /// deployment's feed keeps current; `recorder` writes to the
    /// write-ahead log; `runtime` runs the recorder's futures while a call's
    /// thread waits. `inventory` must fetch from the authenticated backend
    /// on each request. Use [`MtlsInventory`] with the gateway identity.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: DeploymentConfig,
        trust: TrustState,
        engine: DecisionEngine,
        replica: Arc<Mutex<Replica>>,
        recorder: DispatchRecorder,
        exchange: X,
        inventory: Arc<dyn ToolInventory>,
        clock: Arc<dyn Clock>,
        runtime: Handle,
    ) -> Result<Self, DeploymentError> {
        if trust.registry.trust_domain().as_str() != trust.roots.trust_domain().as_str() {
            return Err(DeploymentError::TrustDomain);
        }
        let trust_domain = trust.roots.trust_domain().clone();
        let tenant = trust_domain.as_str().to_owned();
        let zone_key = HmacKey::from_secret(&Secret::<32>::random()?);
        Ok(Self {
            shared: Arc::new(Shared {
                config,
                trust_domain,
                tenant,
                trust: RwLock::new(Arc::new(trust)),
                engine: Mutex::new(engine),
                replica,
                recorder,
                inventory,
                limiter: Mutex::new(RouteLimiter::new()),
                zones: ArgZoneIndex::new(WorkloadIsolation::SharedMutable, 0),
                zone_key,
                clock,
                runtime,
            }),
            exchange,
        })
    }

    /// Replaces the Registry, roots and working certificates for calls that
    /// begin from now on. Refused when the new Registry is for another trust
    /// domain.
    pub fn replace_trust(&self, trust: TrustState) -> Result<(), DeploymentError> {
        if trust.registry.trust_domain().as_str() != self.shared.trust_domain.as_str()
            || trust.roots.trust_domain().as_str() != self.shared.trust_domain.as_str()
        {
            return Err(DeploymentError::TrustDomain);
        }
        let next = Arc::new(trust);
        match self.shared.trust.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
        Ok(())
    }

    /// Replaces the Decision Engine, with the policy store it holds.
    pub fn replace_engine(&self, engine: DecisionEngine) {
        self.shared.with_engine(|current| *current = engine);
    }

    /// The trust the next call will start with.
    #[must_use]
    pub fn trust(&self) -> Arc<TrustState> {
        self.shared.trust()
    }

    /// Reads the Decision Engine, for instance its budget ledger.
    pub fn with_engine<T>(&self, f: impl FnOnce(&DecisionEngine) -> T) -> T {
        self.shared.with_engine(|engine| f(engine))
    }

    /// How many slots `route` has taken in the current rate window.
    #[must_use]
    pub fn route_slots_taken(&self, route: &RouteId) -> usize {
        self.shared.with_limiter(|limiter| limiter.taken(route))
    }

    /// The worst case among the backend's tools: the target a call on the
    /// route is held to until the Engine names the tool.
    fn route_target(trust: &TrustState, route: &RouteId) -> Target {
        let Some(route) = trust.registry.route(route) else {
            return Target::unknown();
        };
        let Some(backend) = trust.registry.backend_by_name(&route.backend) else {
            return Target::unknown();
        };
        let mut classes = BTreeMap::new();
        let mut effect = tatarus_core::Effect::ReadOnly;
        for tool in &backend.tools {
            for class in tool.action_classes().iter() {
                classes.insert(class, ());
            }
            if tool.effect() == tatarus_core::Effect::Destructive
                || (tool.effect() == tatarus_core::Effect::Additive
                    && effect == tatarus_core::Effect::ReadOnly)
            {
                effect = tool.effect();
            }
        }
        let classes: Vec<_> = classes.into_keys().collect();
        Target {
            kind: TargetKind::Tool,
            classes: tatarus_core::ActionClasses::from_recorded(Some(&classes)),
            effect,
        }
    }
}

impl<X: ExchangeSource> Gateway for Deployment<X> {
    type Ports = RoutePorts;
    type Exchange = X::Port;
    type Response = RouteResponse;

    fn trust_domain(&self) -> &TrustDomain {
        &self.shared.trust_domain
    }

    fn now(&self) -> UnixMillis {
        self.shared.now()
    }

    fn begin(&self, route: &RouteId, peer: Option<&PresentedPeer>) -> CallParts<Self> {
        let trust = self.shared.trust();
        let slot = FactsSlot::new();
        let binding = trust
            .registry
            .route(route)
            .and_then(|entry| trust.registry.backend_by_name(&entry.backend))
            .map(|backend| ExchangeBinding {
                audience: backend.resource.clone(),
                sender_cnf_thumbprint: self.exchange.sender_key(),
                hops_left: tatarus_core::limits::delegation::HOPS_CEILING,
            });
        let target = Self::route_target(&trust, route);
        let exchange = self.exchange.port(CallExchange {
            trust: &trust,
            facts: &slot,
            peer,
        });
        let (ports, response) = RoutePorts::begin(
            self.shared.clone(),
            trust,
            route.clone(),
            peer.cloned(),
            slot.clone(),
        );
        CallParts {
            ports,
            exchange,
            intent: WalIntentPort::new(
                self.shared.recorder.clone(),
                self.shared.runtime.clone(),
                self.shared.config.intent_wait,
                slot,
            ),
            response,
            target,
            binding,
            route: RouteSettings::conformant(self.shared.config.message_timeout),
        }
    }

    fn settle(&self, orphan: Orphan) {
        match orphan.budget() {
            Budget::Untouched => {}
            Budget::Release(reservation) => {
                self.shared
                    .with_limiter(|limiter| limiter.release(reservation));
            }
            Budget::Hold(reservation) | Budget::Settled(reservation) => {
                self.shared
                    .with_limiter(|limiter| limiter.settle(reservation));
            }
        }
        if let Some(operation) = orphan.operation() {
            let outcome = orphan.outcome().unwrap_or(Outcome::NotSent);
            let _closed = self
                .shared
                .with_engine(|engine| engine.close_operation(operation, outcome, None));
        }
    }

    fn delivered(&self, _operation: &OperationId, settled: Reservation) {
        // The response hooks closed the operation with the outcome they
        // classified; only the route's slot is left to settle.
        self.shared.with_limiter(|limiter| limiter.settle(settled));
    }

    fn outcome_recorded(&self, record: OutcomeRecord) {
        match record {
            OutcomeRecord::NotRequired | OutcomeRecord::Durable(_) => {}
            OutcomeRecord::Unrecorded(pending) => {
                // The signed outcome no quorum acknowledged. Release 1a has
                // no retry queue; the record is reported so an operator can
                // reconcile the log against the backend.
                tracing::error!(
                    operation = %pending.operation(),
                    outcome = ?pending.outcome(),
                    cause = ?pending.cause(),
                    "outcome not durable: no WAL quorum acknowledged it"
                );
            }
        }
    }
}
