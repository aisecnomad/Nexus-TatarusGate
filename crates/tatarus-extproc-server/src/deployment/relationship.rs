//! Gate 5 relationship and task-scope gate (`RS1`, `POL-010`, `POL-129`, `DEP-126..129`).
//!
//! Wires a [`RelationshipAdapter`] and a relationship store (for example
//! `tatarus-relationship-openfga::OpenFgaStore`) into [`super::Deployment`],
//! enforcing tenant/store scope binding (`RS5`) and fail-closed refusal on
//! denial, malformed record references, missing task scope, lock poison, or
//! store outage. Calls ask the store side by side, each through a handle of its
//! own ([`RelationshipStoreHandles`]), up to the store's own limit.
//!
//! The gate answers for one tenant's store. A rule route is bound only while
//! the signed Registry places it in that tenant: the Registry's namespace of a
//! route is the namespace of the backend it reaches, so a route in another
//! tenant would have its calls judged by this tenant's relationships. Such a
//! route is refused at startup, on every Registry reload, and at request
//! time, as the vault broker refuses a backend outside its tenant.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use tatarus_canon::{Object, Value};
use tatarus_core::{
    BackendName, Clock, Effect, Namespace, Reason, Refusal, RouteId, Stage, Subject, TraceId,
};
use tatarus_registry::{Registry, RouteEntry};
use tatarus_relationship::{
    RecordRef, Relation, RelationshipAdapter, RelationshipOutcome, RelationshipQuery,
    RelationshipStoreHandles, SharedRelationshipAdapter, StoreId, TaskId, TypeError,
};

use super::LockPoisoned;

/// Why a Registry failed Gate 5 relationship binding checks (`N6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelationshipRegistryError {
    /// A configured relationship rule names a route absent from the Registry,
    /// or one the Registry places outside the gate's tenant. Seen from the
    /// tenant's store, a route in another tenant is not there to bind; the
    /// vault broker reports a backend outside its tenant the same way.
    MissingRoute(RouteId),
    /// A Registry route targets a relationship-protected backend without a rule.
    UncoveredRoute {
        /// The unguarded route in the Registry.
        route: RouteId,
        /// The protected backend it targets.
        backend: BackendName,
    },
    /// The internal Registry-binding lock was poisoned.
    Poisoned(LockPoisoned),
}

/// Whether `registry` places `entry` in `tenant`: the route's own namespace
/// and the namespace of the backend or `remote_saas_mcp` server it reaches
/// both equal `tenant`. The Registry already refuses a route whose namespace
/// differs from its target's; both are read here so the gate does not rest on
/// that alone. A target the Registry does not name is in no tenant.
pub(super) fn route_in_tenant(registry: &Registry, entry: &RouteEntry, tenant: &Namespace) -> bool {
    let target = registry
        .backend_by_name(&entry.backend)
        .map(|backend| &backend.namespace)
        .or_else(|| {
            registry
                .remote_saas_mcp_by_name(&entry.backend)
                .map(|remote| &remote.namespace)
        });
    &entry.namespace == tenant && target == Some(tenant)
}

/// Per-route rule mapping a verified tool argument to an OpenFGA record check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipRouteRule {
    relation: Relation,
    record_arg: String,
    record_type: String,
    require_record: bool,
}

impl RelationshipRouteRule {
    /// Builds a validated per-route relationship check rule.
    ///
    /// # Errors
    /// Returns [`TypeError`] if `record_type` is not a valid OpenFGA object type
    /// segment or `record_arg` is empty.
    pub fn new(
        relation: Relation,
        record_arg: impl Into<String>,
        record_type: impl Into<String>,
        require_record: bool,
    ) -> Result<Self, TypeError> {
        let record_arg = record_arg.into();
        let record_type = record_type.into();
        if record_arg.is_empty() {
            return Err(TypeError::InvalidLength { kind: "record_arg" });
        }
        // Validate `record_type` using `RecordRef::parse` grammar so no tuple
        // syntax characters can be injected into the prefix.
        let _ = RecordRef::parse(&format!("{record_type}:probe"))?;
        Ok(Self {
            relation,
            record_arg,
            record_type,
            require_record,
        })
    }

    /// Required relation between the authenticated user and the named record.
    #[must_use]
    pub const fn relation(&self) -> &Relation {
        &self.relation
    }

    /// Canonical tool argument key carrying the record identifier.
    #[must_use]
    pub fn record_arg(&self) -> &str {
        &self.record_arg
    }

    /// OpenFGA object type prefix paired with the argument value.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Whether omitting `record_arg` fails closed (`403`) rather than skipping
    /// the store check (`LIFE-051`).
    #[must_use]
    pub const fn require_record(&self) -> bool {
        self.require_record
    }
}

/// Fail-closed Gate 5 relationship and task-scope enforcer attached to a
/// [`super::Deployment`].
pub struct RelationshipGate {
    adapter: SharedRelationshipAdapter,
    store: Box<dyn RelationshipStoreHandles>,
    tenant: Namespace,
    store_id: StoreId,
    routes: BTreeMap<RouteId, RelationshipRouteRule>,
    /// What the Registries this gate was bound to said about its rules.
    bindings: Mutex<Bindings>,
}

/// Registry facts recorded by [`RelationshipGate::bind_registry`]. Both sets
/// only grow, so a fact seen once keeps failing closed until the process
/// restarts with a configuration that agrees with the Registry.
#[derive(Debug, Default)]
struct Bindings {
    /// Backends reached by at least one configured relationship rule. Any
    /// additional route targeting a protected backend without a rule is refused
    /// at startup, on Registry reload, and at request time (`N6`).
    protected_backends: BTreeSet<BackendName>,
    /// Rule routes a Registry placed outside the gate's tenant. Their calls
    /// are refused at request time rather than judged by this tenant's store.
    foreign_routes: BTreeSet<RouteId>,
}

/// A validated replacement held across the Registry guard commit. Dropping
/// this value before publication leaves the live bindings unchanged.
pub(super) struct StagedBindings<'a> {
    current: MutexGuard<'a, Bindings>,
    next: BTreeSet<BackendName>,
}

impl StagedBindings<'_> {
    pub(super) fn publish(mut self) {
        self.current.protected_backends = self.next;
    }
}

impl fmt::Debug for RelationshipGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelationshipGate")
            .field("tenant", &self.tenant)
            .field("store_id", &self.store_id)
            .field("route_count", &self.routes.len())
            .finish_non_exhaustive()
    }
}

/// Per-call inputs evaluated by [`RelationshipGate::check`].
pub(crate) struct RelationshipCheckInput<'a> {
    pub(crate) route: &'a RouteId,
    pub(crate) backend: &'a BackendName,
    pub(crate) subject: &'a Subject,
    pub(crate) task_id_raw: &'a str,
    pub(crate) arguments: &'a Object,
    pub(crate) tool_name: &'a tatarus_core::ToolName,
    pub(crate) tool_effect: Effect,
    pub(crate) trace_id: &'a TraceId,
    pub(crate) clock: &'a dyn Clock,
}

impl RelationshipGate {
    /// Creates a scope-bound Gate 5 relationship enforcer.
    ///
    /// Automatically binds `adapter` to `(tenant, store_id)` via
    /// [`RelationshipAdapter::bind_scope`] so cross-tenant or cross-store
    /// queries are refused before cache lookup or store dispatch (`RS5`).
    #[must_use]
    pub fn new(
        adapter: RelationshipAdapter,
        store: Box<dyn RelationshipStoreHandles>,
        tenant: Namespace,
        store_id: StoreId,
        routes: BTreeMap<RouteId, RelationshipRouteRule>,
    ) -> Self {
        let adapter = adapter.bind_scope(tenant.clone(), store_id.clone());
        Self {
            adapter: SharedRelationshipAdapter::new(adapter),
            store,
            tenant,
            store_id,
            routes,
            bindings: Mutex::new(Bindings::default()),
        }
    }

    /// Whether `registry` places `entry` in this gate's tenant.
    fn in_tenant(&self, registry: &Registry, entry: &RouteEntry) -> bool {
        route_in_tenant(registry, entry, &self.tenant)
    }

    /// Refuses `entry` as a route outside the tenant, logging the namespaces
    /// the operator needs, which the shared error variant cannot carry.
    fn foreign(&self, entry: &RouteEntry) -> RelationshipRegistryError {
        tracing::error!(
            route = %entry.id,
            backend = %entry.backend,
            namespace = %entry.namespace,
            tenant = %self.tenant,
            "relationship route is outside the relationship tenant; \
             its calls would be judged by another tenant's store"
        );
        RelationshipRegistryError::MissingRoute(entry.id.clone())
    }

    /// Records the protected backends and any out-of-tenant rule routes
    /// resolved from `registry`, and verifies that every rule route exists in
    /// the gate's tenant and no sibling route targets a protected backend
    /// without a rule (`N6`).
    pub(crate) fn bind_registry(
        &self,
        registry: &Registry,
    ) -> Result<(), RelationshipRegistryError> {
        let mut bindings = self
            .bindings
            .lock()
            .map_err(|_| RelationshipRegistryError::Poisoned(LockPoisoned))?;
        let mut missing = None;
        let mut foreign = None;
        for route_id in self.routes.keys() {
            if let Some(entry) = registry.route(route_id) {
                bindings.protected_backends.insert(entry.backend.clone());
                if !self.in_tenant(registry, entry) {
                    bindings.foreign_routes.insert(route_id.clone());
                    foreign.get_or_insert(entry);
                }
            } else if missing.is_none() {
                missing = Some(route_id.clone());
            }
        }
        if let Some(route) = missing {
            return Err(RelationshipRegistryError::MissingRoute(route));
        }
        if let Some(entry) = foreign {
            return Err(self.foreign(entry));
        }
        for entry in registry.routes() {
            if bindings.protected_backends.contains(&entry.backend)
                && !self.routes.contains_key(&entry.id)
            {
                return Err(RelationshipRegistryError::UncoveredRoute {
                    route: entry.id.clone(),
                    backend: entry.backend.clone(),
                });
            }
        }
        Ok(())
    }

    /// Stage the set of protected backends without changing live bindings.
    /// Every configured route must belong to this tenant and every route to
    /// a protected backend must have a rule. Previously recorded foreign
    /// routes remain blocked even after a successful reload.
    pub(super) fn stage_registry(
        &self,
        registry: &Registry,
    ) -> Result<StagedBindings<'_>, RelationshipRegistryError> {
        let current = self
            .bindings
            .lock()
            .map_err(|_| RelationshipRegistryError::Poisoned(LockPoisoned))?;
        let mut backends = current.protected_backends.clone();
        for route_id in self.routes.keys() {
            let Some(entry) = registry.route(route_id) else {
                return Err(RelationshipRegistryError::MissingRoute(route_id.clone()));
            };
            if !self.in_tenant(registry, entry) {
                return Err(self.foreign(entry));
            }
            backends.insert(entry.backend.clone());
        }
        for entry in registry.routes() {
            if backends.contains(&entry.backend) && !self.routes.contains_key(&entry.id) {
                return Err(RelationshipRegistryError::UncoveredRoute {
                    route: entry.id.clone(),
                    backend: entry.backend.clone(),
                });
            }
        }
        Ok(StagedBindings {
            current,
            next: backends,
        })
    }

    /// Evaluates the configured Gate 5 relationship check for `input.route`, if any.
    ///
    /// Returns `Ok(Some(proof))` only when OpenFGA affirmatively verified both
    /// user relationship and task-scope membership (`POL-129`) for an explicit
    /// record argument. Returns `Ok(None)` when the route has no rule and targets
    /// an unprotected backend or when an optional record argument was omitted
    /// (`LIFE-051`). Returns `Err(Refusal)` on denial (`403 PolicyDenied`)—including
    /// any unguarded route targeting a protected backend (`N6`) and any rule route
    /// a bound Registry placed outside the gate's tenant—or outage/poisoned lock
    /// (`503 DependencyUnavailable`).
    pub(crate) fn check(
        &self,
        input: &RelationshipCheckInput<'_>,
    ) -> Result<Option<VerifiedRecordAccess>, Refusal> {
        let rule = {
            let bindings = self.bindings.lock().map_err(|_| {
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(input.trace_id.clone())
                    .with_retry_after_secs(1)
            })?;
            match self.routes.get(input.route) {
                Some(_) if bindings.foreign_routes.contains(input.route) => {
                    return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                        .with_trace(input.trace_id.clone()));
                }
                Some(rule) => rule,
                None if bindings.protected_backends.contains(input.backend) => {
                    return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                        .with_trace(input.trace_id.clone()));
                }
                None => return Ok(None),
            }
        };
        let (record, record_raw) = match input.arguments.get(&rule.record_arg) {
            Some(Value::String(raw)) => {
                // Reject embedded colons so a caller cannot override `record_type`.
                if raw.contains(':') {
                    return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                        .with_trace(input.trace_id.clone()));
                }
                let parsed =
                    RecordRef::parse(&format!("{}:{raw}", rule.record_type)).map_err(|_| {
                        Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                            .with_trace(input.trace_id.clone())
                    })?;
                (Some(parsed), Some(raw.clone()))
            }
            Some(_) => {
                // Present but non-string argument must fail closed rather than bypass Gate 5.
                return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                    .with_trace(input.trace_id.clone()));
            }
            None if rule.require_record => {
                return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                    .with_trace(input.trace_id.clone()));
            }
            None => (None, None),
        };

        let task_id = TaskId::parse(input.task_id_raw).map_err(|_| {
            Refusal::new(Reason::PolicyDenied, Stage::Authorize).with_trace(input.trace_id.clone())
        })?;

        let query = RelationshipQuery {
            tenant: &self.tenant,
            store_id: &self.store_id,
            route_requires_check: true,
            subject: input.subject,
            relation: &rule.relation,
            record: record.as_ref(),
            task_id: &task_id,
            token_task_scope: None,
            tool_effect: input.tool_effect,
        };

        let mut store = self.store.handle();
        match self.adapter.evaluate(&query, &mut *store, input.clock) {
            RelationshipOutcome::Allowed { .. } => Ok(record_raw.map(|raw| VerifiedRecordAccess {
                tenant: self.tenant.clone(),
                backend: input.backend.clone(),
                subject: input.subject.clone(),
                tool: input.tool_name.clone(),
                record_raw: raw,
            })),
            RelationshipOutcome::Skipped { .. } => Ok(None),
            RelationshipOutcome::Denied { reason, .. } => {
                Err(Refusal::new(reason, Stage::Authorize).with_trace(input.trace_id.clone()))
            }
            RelationshipOutcome::Outage(outage) => {
                Err(Refusal::new(outage.reason, Stage::Authorize)
                    .with_trace(input.trace_id.clone())
                    .with_retry_after_secs(outage.retry_after_secs))
            }
        }
    }
}

/// Unforgeable witness produced exclusively when Gate 5 ([`RelationshipGate::check`])
/// receives an affirmative OpenFGA `Allowed` decision for a concrete record argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedRecordAccess {
    tenant: Namespace,
    backend: BackendName,
    subject: Subject,
    tool: tatarus_core::ToolName,
    record_raw: String,
}

std::thread_local! {
    static ACTIVE_RECORD_PROOF: std::cell::RefCell<Option<VerifiedRecordAccess>> =
        const { std::cell::RefCell::new(None) };
}

/// RAII guard binding one Gate 5 [`VerifiedRecordAccess`] to the immediately
/// following synchronous [`tatarus_engine::DecisionEngine::evaluate_call`] on
/// the same thread, clearing it unconditionally on drop.
pub(crate) struct ScopedRecordProof {
    previous: Option<VerifiedRecordAccess>,
    // Drop must restore the same thread-local slot that install replaced.
    _thread_bound: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ScopedRecordProof {
    pub(crate) fn install(proof: Option<VerifiedRecordAccess>) -> Self {
        let previous =
            ACTIVE_RECORD_PROOF.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), proof));
        Self {
            previous,
            _thread_bound: std::marker::PhantomData,
        }
    }
}

impl Drop for ScopedRecordProof {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ACTIVE_RECORD_PROOF.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}

/// [`tatarus_engine::RecordCheck`] implementation that bridges Gate 5's
/// verified OpenFGA `(subject, relation, record)` and `(task_id, contains, record)`
/// decision into Cedar's `record_in_task_scope` fact without duplicating store
/// round-trips or accepting caller-supplied scope booleans.
#[derive(Debug, Default, Clone, Copy)]
pub struct RelationshipRecordCheck;

impl RelationshipRecordCheck {
    /// Creates a [`RelationshipRecordCheck`] that fails closed unless Gate 5
    /// installed an exact matching [`VerifiedRecordAccess`] on this call stack.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl tatarus_engine::RecordCheck for RelationshipRecordCheck {
    fn related(
        &self,
        sub: &Subject,
        tool: &tatarus_policy::Tool,
        record: &Value,
        _now: tatarus_core::UnixMillis,
    ) -> bool {
        let Value::String(raw) = record else {
            return false;
        };
        ACTIVE_RECORD_PROOF.with(|slot| {
            let mut guard = slot.borrow_mut();
            let matches = guard.as_ref().is_some_and(|proof| {
                proof.tenant == tool.namespace
                    && proof.backend == tool.backend
                    && proof.tool == tool.name
                    && proof.subject == *sub
                    && proof.record_raw == *raw
            });
            if matches {
                // Consume on use so one Gate 5 proof cannot cover a second check.
                *guard = None;
                true
            } else {
                false
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{ActionClasses, TrustTier, UnixMillis};
    use tatarus_engine::RecordCheck;
    use tatarus_policy::Tool;

    fn sample_tool() -> Tool {
        Tool {
            namespace: Namespace::parse("records").unwrap(),
            backend: BackendName::parse("records").unwrap(),
            name: tatarus_core::ToolName::parse("annotate_record").unwrap(),
            classes: ActionClasses::most_dangerous(),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        }
    }

    #[test]
    fn record_check_fails_closed_without_gate5_proof() {
        let check = RelationshipRecordCheck::new();
        let sub = Subject::parse("spiffe://tatarus.example/ns/users/sa/alice").unwrap();
        let tool = sample_tool();
        assert!(!check.related(
            &sub,
            &tool,
            &Value::String("inv-1".to_owned()),
            UnixMillis(1_000)
        ));
    }

    #[test]
    fn record_check_matches_exact_scoped_proof_once_and_clears_on_drop() {
        let check = RelationshipRecordCheck::new();
        let sub = Subject::parse("spiffe://tatarus.example/ns/users/sa/alice").unwrap();
        let other_sub = Subject::parse("spiffe://tatarus.example/ns/users/sa/bob").unwrap();
        let tool = sample_tool();
        let proof = VerifiedRecordAccess {
            tenant: tool.namespace.clone(),
            backend: tool.backend.clone(),
            subject: sub.clone(),
            tool: tool.name.clone(),
            record_raw: "inv-1".to_owned(),
        };

        {
            let _guard = ScopedRecordProof::install(Some(proof.clone()));
            let mut other_tool = sample_tool();
            other_tool.name = tatarus_core::ToolName::parse("different_tool").unwrap();
            assert!(!check.related(
                &sub,
                &other_tool,
                &Value::String("inv-1".to_owned()),
                UnixMillis(1_000)
            ));
            assert!(!check.related(
                &other_sub,
                &tool,
                &Value::String("inv-1".to_owned()),
                UnixMillis(1_000)
            ));
            assert!(!check.related(
                &sub,
                &tool,
                &Value::String("inv-2".to_owned()),
                UnixMillis(1_000)
            ));
            assert!(check.related(
                &sub,
                &tool,
                &Value::String("inv-1".to_owned()),
                UnixMillis(1_000)
            ));
            // Single-use: a second query on the same call fails closed.
            assert!(!check.related(
                &sub,
                &tool,
                &Value::String("inv-1".to_owned()),
                UnixMillis(1_000)
            ));
        }

        // Unconsumed proof is cleared unconditionally on Drop.
        {
            let _guard = ScopedRecordProof::install(Some(proof));
        }
        assert!(!check.related(
            &sub,
            &tool,
            &Value::String("inv-1".to_owned()),
            UnixMillis(1_000)
        ));
    }
}
