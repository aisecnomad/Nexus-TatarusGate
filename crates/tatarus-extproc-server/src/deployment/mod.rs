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
//! [`Deployment::replace_engine`]. With durable accounting, open operations
//! and usage survive the replacement. In-memory replacements ignore outcomes
//! for operations they did not open.
//!
//! # Vault credential release
//!
//! The gateway checks the caller workload and Pod, transaction, subject,
//! logical agent, backend and tool when issuing a grant. It checks the
//! same selectors against the local signed replica again after WAL quorum,
//! once it holds the broker and adapter locks. The second check consumes
//! the proof. A new credential requires a fresh or warning-state heartbeat,
//! even for reads on an existing delegation tree. An unavailable replica
//! or elapsed release deadline produces a retryable failure.
//!
//! A user session cutoff is evaluated against the authenticated root
//! session start. The current delegation JWT carries no such timestamp,
//! so a matching cutoff conservatively refuses the call, including a user
//! who reauthenticated after the cutoff. A renewed token's issue time cannot
//! establish when its delegation tree began.
//!
//! This check sees the revocation state applied locally at release time.
//! It cannot observe kills still in transit or retract a credential already
//! released by the adapter. The read-only Vault route needs separate
//! end-to-end qualification.
//!
//! # Release 1a limits, stated
//!
//! - Taint: no taint evidence reaches the gateway, so every call is
//!   evaluated with [`tatarus_core::TaintView::Unknown`], which the Engine treats as fully
//!   tainted. Policies that require an untainted tree deny.
//! - Approvals: a trusted embedding host can use
//!   [`Deployment::install_task_grant`] and [`Deployment::stage_approved_write`]
//!   for the exact approved additive request. The Token Service must hold
//!   the matching redeemable ticket. The standalone executable exposes no
//!   staging API; an unstaged policy hold is refused rather than paused.
//! - Zones: argument zones are derived against an empty literal index, so
//!   `arg_zones` carries no entries and policies that need one deny.
//! - Token exchange: [`TokenServiceExchange`] supports plain-backend reads
//!   and the approved additive profile; it refuses high-impact classes,
//!   agent delegations and tools without a registered scope. An embedding
//!   host can select another [`ExchangeSource`], such as [`VaultBrokerExchange`];
//!   its behavior requires separate qualification.

mod authority;
mod egress_cert;
mod exchange;
mod grant_counter;
mod inventory;
mod limiter;
mod ports;
mod publication;
mod relationship;
mod release;
mod response;
mod security;
mod session;
mod shares;
mod spool;
mod vault;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tatarus_advisor_opa::OpaAdvisor;
use tatarus_audit_ledger::NodeInstanceId;
use tatarus_core::{
    Clock, Namespace, OperationId, Outcome, ResourceUri, RouteId, SpiffeId, TaintView, TrustDomain,
    Txn, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{HmacKey, Secret};
use tatarus_dispatch_record::{DispatchRecorder, OutcomeRecord};
use tatarus_engine::{DecisionEngine, EnginePoisoned, SharedEngine};
use tatarus_envoy::ExchangeBinding;
use tatarus_extproc::{FactsSlot, WalIntentPort};
use tatarus_inspection::{ArgZoneIndex, WorkloadIsolation};
use tatarus_mcp::Implementation;
use tatarus_node_state::NodeStateVerifier;
use tatarus_pep::{Budget, Orphan, Reservation, Target, TargetKind};
use tatarus_receipt_spool::Recorder as SpoolRecorder;
use tatarus_registry::Registry;
use tatarus_revocation_state::revocation::{Block, Kind, Operation, Replica};
use tatarus_state_store::TaintSource;
use tatarus_trace::SpanSink;
use tatarus_trust::TrustRoots;
use tokio::runtime::Handle;

use crate::gateway::{CallParts, Gateway, RouteSettings};
use crate::peer::PresentedPeer;
pub(crate) use authority::{CeremonyAssessError, CeremonyRevocationCheck, StageRemoteWriteError};
pub use egress_cert::{EgressCertError, EgressCertificate, EgressCertificateSource};
pub use exchange::{CallExchange, ExchangeSource, ServicePort, TokenServiceExchange};
pub use grant_counter::{PostgresGrantCounter, PostgresGrantCounterConfig};
pub use inventory::{InventoryUnavailable, MtlsInventory, ToolInventory};
use limiter::DiscoveryLimiter;
pub use limiter::{Limited, RouteLimiter};
pub use ports::RoutePorts;
pub use relationship::{RelationshipGate, RelationshipRecordCheck, RelationshipRouteRule};
pub use release::{GatewayReleaseAuthority, ReleaseFault, ReleaseGrant};
pub use response::RouteResponse;
pub use security::{SecurityAdapterError, SecurityAdapters, attach_gates};
use shares::CallerShares;
pub use shares::{CallerLimits, CallerLimitsError};
use spool::ReceiptSpoolGate;
pub use vault::{VaultBrokerExchange, VaultExchangePort, VaultRouteBinding};

/// Error returned when an internal security-state mutex was poisoned by a
/// prior panic. Callers must fail closed rather than acting on potentially
/// partially mutated policy, revocation, or rate-limit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("internal security state lock poisoned; failing closed")]
pub struct LockPoisoned;

impl From<EnginePoisoned> for LockPoisoned {
    fn from(_: EnginePoisoned) -> Self {
        Self
    }
}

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
    /// How many calls one caller may have on the request path at once.
    pub caller_limits: CallerLimits,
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

/// Which working certificates to install with a staged Registry.
#[derive(Debug, Clone, Copy)]
pub enum WorkingKeyPolicy {
    /// Use the certificates supplied with the new trust state.
    Supplied,
    /// Keep only current certificates that verify under the new roots.
    RetainVerified,
}

/// Why a deployment could not be built.
#[derive(Debug, thiserror::Error)]
pub enum DeploymentError {
    /// The gateway's local accounting could not be recovered or fenced.
    #[error("local accounting: {0}")]
    Accounting(#[from] tatarus_engine::AccountingError),
    /// The Registry was signed for another trust domain than the roots.
    #[error("the Registry's trust domain is not the trust roots'")]
    TrustDomain,
    /// The process has no randomness for one of its own keys.
    #[error("no randomness for a process key: {0}")]
    Randomness(#[from] tatarus_crypto::RandomError),
    /// The vault release authority could not install its revocation check.
    #[error("the vault release authority could not be armed")]
    ReleaseAuthority,
    /// A relationship rule names a route absent from the signed Registry.
    #[error("relationship route {0} is absent from the signed Registry")]
    MissingRelationshipRoute(RouteId),
    /// A Registry route targets a relationship-protected backend without a rule (`N6`).
    #[error(
        "route {route} targets relationship-protected backend {backend} without a relationship rule"
    )]
    UncoveredRelationshipRoute {
        /// The unguarded route in the Registry.
        route: RouteId,
        /// The protected backend it targets.
        backend: tatarus_core::BackendName,
    },
    /// A vault binding names a backend absent from the signed Registry.
    #[error("vault backend {0} is absent from the signed Registry")]
    MissingVaultBackend(tatarus_core::BackendName),
    /// A vault broker tenant is not a valid RFC 1123 namespace.
    #[error("vault tenant must be a valid RFC 1123 namespace")]
    InvalidVaultTenant,
    /// The Registry version guard rejected or could not persist the staged update.
    #[error("registry commit failed: {0}")]
    RegistryCommit(#[source] Box<crate::files::LoadError>),
    /// The policy version guard rejected or could not persist the staged policy bundle.
    #[error("policy bundle commit failed: {0}")]
    PolicyCommit(#[source] Box<crate::files::LoadError>),
    /// The live Decision Engine rejected the replacement policy store.
    #[error("policy store reload refused: {0}")]
    PolicyReload(#[from] tatarus_engine::PolicyReloadError),
    /// An internal security-state lock was poisoned.
    #[error(transparent)]
    Poisoned(#[from] LockPoisoned),
}

/// What every call shares. Private: calls reach it through [`RoutePorts`].
pub(crate) struct Shared {
    config: DeploymentConfig,
    trust_domain: TrustDomain,
    tenant: String,
    trust: RwLock<Arc<TrustState>>,
    engine: SharedEngine,
    authority: authority::Authority,
    replica: Arc<Mutex<Replica>>,
    recorder: DispatchRecorder,
    inventory: Arc<dyn ToolInventory>,
    publication: Option<publication::Check>,
    callers: Arc<CallerShares>,
    limiter: Mutex<RouteLimiter>,
    discovery: Mutex<DiscoveryLimiter>,
    zones: ArgZoneIndex,
    zone_key: HmacKey,
    sessions: session::SessionKey,
    clock: Arc<dyn Clock>,
    runtime: Handle,
    advisor: RwLock<Option<OpaAdvisor>>,
    node_state: RwLock<Option<Arc<Mutex<NodeStateVerifier>>>>,
    span_sink: RwLock<Option<SpanSink>>,
    relationship: RwLock<Option<Arc<RelationshipGate>>>,
    receipt_spool: RwLock<Option<Arc<ReceiptSpoolGate>>>,
    taint_source: RwLock<Option<Arc<dyn TaintSource>>>,
    releases: Option<Arc<release::GatewayReleaseAuthority>>,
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
        // the whole value atomically.
        match self.trust.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The Decision Engine every call is evaluated on.
    pub(crate) fn engine(&self) -> &SharedEngine {
        &self.engine
    }

    /// Runs `f` on the Decision Engine while every other call waits.
    pub(crate) fn with_engine<T>(
        &self,
        f: impl FnOnce(&mut DecisionEngine) -> T,
    ) -> Result<T, LockPoisoned> {
        Ok(self.engine.with(f)?)
    }

    /// Reads the Decision Engine without persisting accounting state.
    pub(crate) fn inspect_engine<T>(
        &self,
        f: impl FnOnce(&DecisionEngine) -> T,
    ) -> Result<T, LockPoisoned> {
        Ok(self.engine.inspect(f)?)
    }

    pub(crate) fn with_replica<T>(&self, f: impl FnOnce(&Replica) -> T) -> Result<T, LockPoisoned> {
        let guard = self.replica.lock().map_err(|_| LockPoisoned)?;
        Ok(f(&guard))
    }

    /// The calls each caller has on the request path.
    pub(crate) const fn callers(&self) -> &Arc<CallerShares> {
        &self.callers
    }

    pub(crate) fn with_limiter<T>(
        &self,
        f: impl FnOnce(&mut RouteLimiter) -> T,
    ) -> Result<T, LockPoisoned> {
        let mut guard = self.limiter.lock().map_err(|_| LockPoisoned)?;
        Ok(f(&mut guard))
    }

    pub(crate) fn with_discovery<T>(
        &self,
        f: impl FnOnce(&mut DiscoveryLimiter) -> T,
    ) -> Result<T, LockPoisoned> {
        let mut guard = self.discovery.lock().map_err(|_| LockPoisoned)?;
        Ok(f(&mut guard))
    }

    pub(crate) fn advisor(&self) -> Result<Option<OpaAdvisor>, LockPoisoned> {
        let guard = self.advisor.read().map_err(|_| LockPoisoned)?;
        Ok(guard.clone())
    }

    pub(crate) fn relationship(&self) -> Result<Option<Arc<RelationshipGate>>, LockPoisoned> {
        let guard = self.relationship.read().map_err(|_| LockPoisoned)?;
        Ok(guard.clone())
    }

    pub(crate) fn receipt_spool(&self) -> Result<Option<Arc<ReceiptSpoolGate>>, LockPoisoned> {
        let guard = self.receipt_spool.read().map_err(|_| LockPoisoned)?;
        Ok(guard.clone())
    }

    pub(crate) fn taint_view(
        &self,
        tenant: Option<Namespace>,
        tree: &Txn,
        now: UnixMillis,
    ) -> TaintView {
        let Some(tenant) = tenant else {
            return TaintView::Unknown;
        };
        let Ok(guard) = self.taint_source.read() else {
            return TaintView::Unknown;
        };
        let Some(source) = guard.as_ref() else {
            return TaintView::Unknown;
        };
        source.taint_view(&tenant, tree, now)
    }

    pub(crate) fn span_sink(&self) -> Option<SpanSink> {
        self.span_sink.read().ok().and_then(|g| g.clone())
    }

    pub(crate) fn sessions(&self) -> &session::SessionKey {
        &self.sessions
    }

    pub(crate) fn zones(&self) -> (&ArgZoneIndex, &HmacKey) {
        (&self.zones, &self.zone_key)
    }

    pub(crate) fn clock(&self) -> &dyn Clock {
        &*self.clock
    }

    pub(crate) fn now(&self) -> UnixMillis {
        self.clock.now()
    }

    fn report_unresolved(&self, operation: &OperationId) {
        let deadline = self.now().plus(Duration::from_secs(300));
        tracing::error!(
            %operation,
            reconciliation_owner = "gateway-on-call",
            escalate_by_ms = deadline.0,
            "operation unresolved; reconcile before dependent writes"
        );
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
    /// Recover budget, behavior and operation accounting before serving calls.
    /// `initialize` creates the first snapshot once; ordinary starts resume it.
    /// A shared persistent directory still permits only one local writer and
    /// is not a multi-replica state backend.
    ///
    /// # Errors
    /// Missing/corrupt state, unsafe files, another writer or incompatible limits.
    pub fn with_local_accounting(
        self,
        directory: &std::path::Path,
        initialize: bool,
    ) -> Result<Self, DeploymentError> {
        self.shared
            .engine
            .enable_local_accounting(directory, initialize)?;
        Ok(self)
    }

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
        let sessions = session::SessionKey::generate()?;
        let releases = exchange.release_authority();
        if let Some(authority) = &releases {
            arm_release_oracle(authority, &replica, &tenant)?;
        }
        let callers = Arc::new(CallerShares::new(config.caller_limits));
        Ok(Self {
            shared: Arc::new(Shared {
                config,
                trust_domain,
                tenant,
                trust: RwLock::new(Arc::new(trust)),
                engine: SharedEngine::new(engine),
                authority: authority::Authority::default(),
                replica,
                recorder,
                inventory,
                publication: None,
                callers,
                limiter: Mutex::new(RouteLimiter::new()),
                discovery: Mutex::new(DiscoveryLimiter::new()),
                zones: ArgZoneIndex::new(WorkloadIsolation::SharedMutable, 0),
                zone_key,
                sessions,
                clock,
                runtime,
                advisor: RwLock::new(None),
                node_state: RwLock::new(None),
                span_sink: RwLock::new(None),
                relationship: RwLock::new(None),
                receipt_spool: RwLock::new(None),
                taint_source: RwLock::new(None),
                releases,
            }),
            exchange,
        })
    }

    /// Attaches a live restrict-only [`OpaAdvisor`] to Gate 5b (`OA1`).
    ///
    /// Also enables `advisor_required` on the embedded [`DecisionEngine`] so
    /// every call consults the configured OPA advisor and fails closed on
    /// timeout or error.
    pub fn with_opa_advisor(self, advisor: OpaAdvisor) -> Self {
        if let Ok(mut slot) = self.shared.advisor.write() {
            *slot = Some(advisor);
        }
        if let Err(LockPoisoned) = self.shared.with_engine(|engine| engine.set_advisor(true)) {
            tracing::error!("decision engine lock poisoned while enabling OPA advisor");
        }
        self
    }

    /// Attaches a scope-bound Gate 5 [`RelationshipGate`] (`RS1`, `POL-010`,
    /// `POL-129`, `DEP-126..129`) enforcing user-to-record relationships and
    /// task-scope membership before policy evaluation and dispatch.
    pub fn with_relationship_gate(self, gate: Arc<RelationshipGate>) -> Self {
        let current_trust = self.shared.trust();
        if let Err(error) = gate.bind_registry(&current_trust.registry) {
            tracing::error!(
                ?error,
                "relationship gate bound against Registry with missing or uncovered route; \
                 unguarded routes on protected backends will fail closed"
            );
        }
        if let Ok(mut slot) = self.shared.relationship.write() {
            *slot = Some(gate);
        }
        self
    }

    /// Attaches a durable local [`SpoolRecorder`] (`tatarus-receipt-spool`,
    /// `RS1`, `OBS-058..064`, `DEP-162..164`) for high-impact backpressure
    /// admission at Gate 5 and non-blocking chained decision/outcome receipts.
    ///
    /// `start_seq` is the 1-based next sequence number for `stream` (pass `1`
    /// for a new stream).
    ///
    /// # Errors
    /// Returns [`DeploymentError::Randomness`] if the keyed argument-digest
    /// HMAC key cannot be generated, or [`DeploymentError::Poisoned`] if the
    /// spool lock cannot be acquired.
    pub fn with_receipt_spool(
        self,
        recorder: SpoolRecorder,
        stream: NodeInstanceId,
        start_seq: u64,
    ) -> Result<Self, DeploymentError> {
        let gate = Arc::new(ReceiptSpoolGate::new(recorder, stream, start_seq)?);
        *self
            .shared
            .receipt_spool
            .write()
            .map_err(|_| LockPoisoned)? = Some(gate);
        Ok(self)
    }

    /// Attaches a fail-closed live [`TaintSource`] (`INV-10`, `RMP-092`) that
    /// supplies verified per-tree taint views to Gate 5.
    ///
    /// Without one (the Release 1a default), every call evaluates with
    /// [`TaintView::Unknown`] (fully tainted). Missing, stale, pending,
    /// cross-tenant, or poisoned observations also fail closed to
    /// [`TaintView::Unknown`].
    pub fn with_taint_source(self, source: Arc<dyn TaintSource>) -> Self {
        if let Ok(mut slot) = self.shared.taint_source.write() {
            *slot = Some(source);
        }
        self
    }

    /// Stores a [`NodeStateVerifier`] for the embedding application (`M-144-1`).
    ///
    /// The gateway does not consult it on requests or persist its revocation
    /// list. The application must verify node state before relying on it.
    pub fn with_node_state_verifier(self, verifier: Arc<Mutex<NodeStateVerifier>>) -> Self {
        if let Ok(mut slot) = self.shared.node_state.write() {
            *slot = Some(verifier);
        }
        self
    }

    /// Returns the stored verifier, or `None` if absent or its slot was poisoned.
    #[must_use]
    pub fn node_state_verifier(&self) -> Option<Arc<Mutex<NodeStateVerifier>>> {
        self.shared.node_state.read().ok().and_then(|g| g.clone())
    }

    /// Attaches a bounded non-blocking OpenTelemetry [`SpanSink`] so Gate 8
    /// emits structured gateway spans (`TR1`, `RMP-014`).
    pub fn with_span_sink(self, sink: SpanSink) -> Self {
        if let Ok(mut slot) = self.shared.span_sink.write() {
            *slot = Some(sink);
        }
        self
    }

    /// Verifies that `trust` matches this deployment's trust domain and
    /// satisfies all armed Gate 5 relationship and Gate 7 vault Registry
    /// bindings without mutating live deployment state (`N1`, `N6`).
    ///
    /// # Errors
    /// Returns [`DeploymentError`] if the trust domain differs, a bound route
    /// or vault backend is missing, or a route targets a protected backend
    /// without a relationship rule.
    pub fn check_trust(&self, trust: &TrustState) -> Result<(), DeploymentError> {
        let gate = self.shared.relationship()?;
        self.stage_trust_bindings(trust, gate.as_deref())
            .map(|_| ())
    }

    fn stage_trust_bindings<'a>(
        &self,
        trust: &TrustState,
        gate: Option<&'a RelationshipGate>,
    ) -> Result<Option<relationship::StagedBindings<'a>>, DeploymentError> {
        if trust.registry.trust_domain().as_str() != self.shared.trust_domain.as_str()
            || trust.roots.trust_domain().as_str() != self.shared.trust_domain.as_str()
        {
            return Err(DeploymentError::TrustDomain);
        }
        self.exchange
            .check_registry(&trust.registry)
            .map_err(DeploymentError::MissingVaultBackend)?;
        gate.map(|gate| gate.stage_registry(&trust.registry))
            .transpose()
            .map_err(|err| match err {
                relationship::RelationshipRegistryError::MissingRoute(route) => {
                    DeploymentError::MissingRelationshipRoute(route)
                }
                relationship::RelationshipRegistryError::UncoveredRoute { route, backend } => {
                    DeploymentError::UncoveredRelationshipRoute { route, backend }
                }
                relationship::RelationshipRegistryError::Poisoned(poisoned) => {
                    DeploymentError::Poisoned(poisoned)
                }
            })
    }

    /// Replaces the Registry, roots and working certificates for calls that
    /// begin from now on. Refused when the new Registry is for another trust
    /// domain, omits a route or backend bound by an armed security adapter, or
    /// introduces an unguarded route on a relationship-protected backend (`N6`).
    pub fn replace_trust(&self, trust: TrustState) -> Result<(), DeploymentError> {
        self.install_trust(trust, WorkingKeyPolicy::Supplied, None)
            .map(|_| ())
    }

    /// Replaces the Registry and trust roots while retaining previously loaded
    /// working certificates that still verify under the new roots (`R2-M4`).
    ///
    /// Used on `SIGHUP` when live working-key refresh is enabled and the Token
    /// Service is temporarily unavailable so Registry or root updates install
    /// immediately without waiting on network recovery. If no loaded working
    /// certificate verifies under the new roots, the retained set is empty and
    /// incoming credentials fail closed until refresh succeeds.
    ///
    /// # Errors
    /// Returns [`DeploymentError`] if trust-domain or security-adapter Registry
    /// bindings fail.
    pub fn replace_trust_retaining_verified_keys(
        &self,
        trust: TrustState,
    ) -> Result<usize, DeploymentError> {
        self.install_trust(trust, WorkingKeyPolicy::RetainVerified, None)
    }

    /// Install a staged Registry after all bindings and the durable version
    /// guard accept it. Returns the number of installed working certificates.
    ///
    /// # Errors
    /// A deployment check or guard failure leaves the live trust and relationship
    /// bindings untouched.
    pub fn replace_trust_persisted(
        &self,
        trust: TrustState,
        keys: WorkingKeyPolicy,
        inputs: &crate::files::Inputs,
    ) -> Result<usize, DeploymentError> {
        self.install_trust(trust, keys, Some(inputs))
    }

    /// Hot-swaps the live Decision Engine's [`tatarus_policy::PolicyStore`]
    /// while preserving all live budget reservations, spend counters, behaviour
    /// detector history, task grants, and open/finalized operations.
    ///
    /// # Errors
    /// Returns [`tatarus_engine::PolicyReloadError`] on trust-domain mismatch,
    /// version rollback, or a poisoned engine.
    pub fn replace_policy_store(
        &self,
        next: tatarus_policy::PolicyStore,
    ) -> Result<tatarus_engine::PolicyStoreSwap, tatarus_engine::PolicyReloadError> {
        self.shared.engine.replace_policy_store(next)
    }

    /// Atomically commits and installs a staged Registry, working certificates,
    /// and (when changed) policy bundle on `SIGHUP` while preserving 100% of
    /// live engine budgets, behaviour history, grants, and open operations.
    ///
    /// Pre-validates relationship bindings, vault bindings, and Engine policy
    /// monotonicity BEFORE advancing any persisted version guard (`N1`).
    ///
    /// # Errors
    /// A binding, monotonicity, or version-guard failure leaves the live trust,
    /// policy store, and relationship bindings untouched.
    pub fn replace_trust_and_policy_persisted(
        &self,
        reload: crate::files::StagedReload,
        keys: WorkingKeyPolicy,
        inputs: &crate::files::Inputs,
        now: UnixMillis,
    ) -> Result<(usize, Option<tatarus_engine::PolicyStoreSwap>), DeploymentError> {
        let crate::files::StagedReload { mut trust, policy } = reload;
        let gate = self.shared.relationship()?;
        let bindings = self.stage_trust_bindings(&trust, gate.as_deref())?;
        if let Some(staged_policy) = &policy {
            self.shared
                .engine
                .check_policy_store_replacement(staged_policy.store())?;
        }
        let mut current = self
            .shared
            .trust
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(keys, WorkingKeyPolicy::RetainVerified) {
            trust.working_certificates = tatarus_token_api::verified_working_certificates(
                current.working_certificates.clone(),
                &trust.roots,
                &self.shared.config.token_service,
                now,
            )
            .unwrap_or_default();
        }
        let count = trust.working_certificates.len();
        let next = Arc::new(trust);
        let installed_meta = if let Some(staged_policy) = &policy {
            inputs
                .commit_policy_guard(staged_policy, now)
                .map_err(|err| DeploymentError::PolicyCommit(Box::new(err)))?;
            Some(staged_policy.installed_meta())
        } else {
            None
        };
        inputs
            .commit_registry(&next.registry)
            .map_err(|err| DeploymentError::RegistryCommit(Box::new(err)))?;
        let swap = match policy {
            Some(staged_policy) => Some(
                self.shared
                    .engine
                    .replace_policy_store(staged_policy.into_store())?,
            ),
            None => None,
        };
        if let Some((digest, version, schema)) = installed_meta {
            inputs.mark_policy_installed(digest, version, schema);
        }
        if let Some(bindings) = bindings {
            bindings.publish();
        }
        *current = next;
        Ok((count, swap))
    }

    fn install_trust(
        &self,
        mut trust: TrustState,
        keys: WorkingKeyPolicy,
        inputs: Option<&crate::files::Inputs>,
    ) -> Result<usize, DeploymentError> {
        let gate = self.shared.relationship()?;
        let bindings = self.stage_trust_bindings(&trust, gate.as_deref())?;
        let mut current = self
            .shared
            .trust
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(keys, WorkingKeyPolicy::RetainVerified) {
            trust.working_certificates = tatarus_token_api::verified_working_certificates(
                current.working_certificates.clone(),
                &trust.roots,
                &self.shared.config.token_service,
                self.shared.clock.now(),
            )
            .unwrap_or_default();
        }
        let count = trust.working_certificates.len();
        let next = Arc::new(trust);
        // Prepare both replacements before advancing the version guard.
        // Only infallible swaps follow a successful durable commit.
        if let Some(inputs) = inputs {
            inputs
                .commit_registry(&next.registry)
                .map_err(|err| DeploymentError::RegistryCommit(Box::new(err)))?;
        }
        if let Some(bindings) = bindings {
            bindings.publish();
        }
        *current = next;
        Ok(count)
    }

    /// Refreshes only the token keys, verified against the roots held under the
    /// same lock. A concurrent signed Registry reload cannot be rolled back by
    /// a delayed key response. The Engine and all replay/budget state survive.
    ///
    /// # Errors
    /// Refuses a set without a current certificate for this Token Service.
    pub fn refresh_working_certificates(
        &self,
        certificates: Vec<Envelope>,
    ) -> Result<(), tatarus_token_api::WorkingKeysError> {
        let mut current = self
            .shared
            .trust
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let certificates = tatarus_token_api::verified_working_certificates(
            certificates,
            &current.roots,
            &self.shared.config.token_service,
            self.shared.clock.now(),
        )?;
        // Avoid reallocating `Arc<TrustState>` on no-op periodic polls; in-flight
        // calls and `release_list` check `Arc::ptr_eq(&self.trust, &shared.trust())`.
        if certificates == current.working_certificates {
            return Ok(());
        }
        *current = Arc::new(TrustState {
            registry: current.registry.clone(),
            roots: current.roots.clone(),
            working_certificates: certificates,
        });
        Ok(())
    }

    /// Replaces the Decision Engine, with the policy store it holds.
    /// Durable accounting is carried forward. If the replacement has
    /// incompatible limits, the previous engine stays in use.
    pub fn replace_engine(&self, mut engine: DecisionEngine) {
        if let Ok(Some(_)) = self.shared.advisor() {
            engine.set_advisor(true);
        }
        if let Err(error) = self.shared.engine.replace_engine(engine) {
            tracing::error!(%error, "decision engine reload failed");
        }
    }

    /// The trust the next call will start with.
    #[must_use]
    pub fn trust(&self) -> Arc<TrustState> {
        self.shared.trust()
    }

    /// Reads the Decision Engine, for instance its budget ledger.
    ///
    /// Returns `None` without calling `f` if the engine mutex was poisoned.
    /// Use this when the result has no `Default` or when an unavailable
    /// engine must be distinguished from a valid result.
    pub fn try_with_engine<T>(&self, f: impl FnOnce(&DecisionEngine) -> T) -> Option<T> {
        self.shared.inspect_engine(f).ok()
    }

    /// Reads the Decision Engine, for instance its budget ledger.
    ///
    /// Requires `T: Default`. If the engine mutex was poisoned, this returns
    /// `T::default()` without calling `f`. Use [`Self::try_with_engine`] when
    /// a default could be mistaken for a real reading.
    pub fn with_engine<T>(&self, f: impl FnOnce(&DecisionEngine) -> T) -> T
    where
        T: Default,
    {
        self.shared.inspect_engine(f).unwrap_or_default()
    }

    /// How many slots `route` has taken in the current rate window.
    #[must_use]
    pub fn route_slots_taken(&self, route: &RouteId) -> usize {
        self.shared
            .with_limiter(|limiter| limiter.taken(route))
            .unwrap_or(usize::MAX)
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
            audience: Some(backend.resource.clone()),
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
        // There is no caller left to signal on a disconnected stream.
        // The settlement path still logs every recording failure.
        self.settle_with_receipt(orphan);
    }

    fn settle_with_receipt(&self, orphan: Orphan) -> bool {
        match orphan.budget() {
            Budget::Untouched => {}
            Budget::Release(reservation) => {
                if let Err(LockPoisoned) = self
                    .shared
                    .with_limiter(|limiter| limiter.release(reservation))
                {
                    tracing::error!("route limiter lock poisoned while releasing reservation");
                }
            }
            Budget::Hold(reservation) | Budget::Settled(reservation) => {
                if let Err(LockPoisoned) = self
                    .shared
                    .with_limiter(|limiter| limiter.settle(reservation))
                {
                    tracing::error!("route limiter lock poisoned while settling reservation");
                }
            }
        }
        if let Some(operation) = orphan.operation() {
            let outcome = orphan.outcome().unwrap_or(Outcome::NotSent);
            if outcome == Outcome::Unknown {
                self.shared.report_unresolved(operation);
            }
            if let Err(LockPoisoned) = self
                .shared
                .with_engine(|engine| engine.close_operation(operation, outcome, None))
            {
                tracing::error!(
                    operation = %operation,
                    "decision engine lock poisoned while closing orphaned operation"
                );
            }
            if let Some(authority) = &self.shared.releases {
                authority.cancel_live(operation);
            }
            let Ok(spool) = self.shared.receipt_spool() else {
                tracing::error!(
                    %operation,
                    "receipt spool lock poisoned while settling an orphaned call"
                );
                return false;
            };
            if let Some(spool) = spool
                && let Err(fault) = spool.record_settled(operation, outcome, self.shared.now())
            {
                tracing::error!(%fault, %operation, "orphaned receipt unrecorded, reconcile the operation");
                return false;
            }
        }
        true
    }

    fn delivered(&self, _operation: &OperationId, settled: Reservation) {
        // A write may still require reconciliation. Settle the slot only.
        if let Err(LockPoisoned) = self.shared.with_limiter(|limiter| limiter.settle(settled)) {
            tracing::error!("route limiter lock poisoned while settling delivered call");
        }
    }

    fn outcome_recorded(&self, record: OutcomeRecord) {
        match record {
            OutcomeRecord::NotRequired | OutcomeRecord::Durable(_) => {}
            OutcomeRecord::Unrecorded(pending) => {
                // The service journals signed outcomes before append. A
                // signing or storage failure still requires reconciliation.
                tracing::error!(
                    operation = %pending.operation(),
                    outcome = ?pending.outcome(),
                    cause = ?pending.cause(),
                    "outcome unrecorded by WAL quorum; reconcile before any action"
                );
            }
        }
    }
}

fn arm_release_oracle(
    authority: &release::GatewayReleaseAuthority,
    replica: &Arc<Mutex<Replica>>,
    tenant: &str,
) -> Result<(), DeploymentError> {
    let replica = Arc::clone(replica);
    let tenant = tenant.to_owned();
    let vault_tenant = authority.tenant_id().to_owned();
    authority
        .set_call_oracle(move |scope| {
            // Use the issuing call's complete set again after WAL quorum.
            // A new credential requires a fresh replica even for a read on
            // an existing tree. The replica evaluates cutoffs and freshness
            // against the same locked snapshot.
            const REQUIRED: [Kind; 7] = [
                Kind::Workload,
                Kind::Instance,
                Kind::Transaction,
                Kind::User,
                Kind::LogicalAgent,
                Kind::Backend,
                Kind::Tool,
            ];
            let scopes: std::collections::BTreeSet<&str> =
                scope.selectors.iter().map(|s| s.tenant.as_str()).collect();
            if !scopes.contains(tenant.as_str())
                || !scopes.contains(vault_tenant.as_str())
                || scopes.iter().any(|scope_tenant| {
                    !REQUIRED.iter().all(|kind| {
                        scope
                            .selectors
                            .iter()
                            .any(|s| s.tenant == *scope_tenant && s.kind == *kind)
                    })
                })
            {
                return Err(());
            }
            let guard = replica.lock().map_err(|_| ())?;
            match guard.check_with_tree_start(
                &scope.selectors,
                scope.tree_started,
                Operation::NewDelegation,
                std::time::Instant::now(),
            ) {
                Ok(()) => Ok(false),
                Err(Block::Revoked) => Ok(true),
                Err(Block::Unavailable) => Err(()),
            }
        })
        .map_err(|_| DeploymentError::ReleaseAuthority)
}
