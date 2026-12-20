//! Gate 5 relationship and task-scope gate (`RS1`, `POL-010`, `POL-129`, `DEP-126..129`).
//!
//! Wires [`RelationshipAdapter`] and a [`RelationshipStorePort`] (for example
//! `tatarus-relationship-openfga::OpenFgaStore`) into [`super::Deployment`],
//! enforcing tenant/store scope binding (`RS5`) and fail-closed refusal on
//! denial, malformed record references, missing task scope, lock poison, or
//! store outage.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use tatarus_canon::{Object, Value};
use tatarus_core::{
    BackendName, Effect, Namespace, Reason, Refusal, RouteId, Stage, Subject, TraceId, UnixMillis,
};
use tatarus_relationship::{
    RecordRef, Relation, RelationshipAdapter, RelationshipOutcome, RelationshipQuery,
    RelationshipStorePort, StoreId, TaskId, TypeError,
};

use super::LockPoisoned;

/// Why a Registry failed Gate 5 relationship binding checks (`N6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelationshipRegistryError {
    /// A configured relationship rule names a route absent from the Registry.
    MissingRoute(RouteId),
    /// A Registry route targets a relationship-protected backend without a rule.
    UncoveredRoute {
        /// The unguarded route in the Registry.
        route: RouteId,
        /// The protected backend it targets.
        backend: BackendName,
    },
    /// The internal protected-backend set lock was poisoned.
    Poisoned(LockPoisoned),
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
    adapter: Mutex<RelationshipAdapter>,
    store: Mutex<Box<dyn RelationshipStorePort + Send>>,
    tenant: Namespace,
    store_id: StoreId,
    routes: BTreeMap<RouteId, RelationshipRouteRule>,
    /// Backends reached by at least one configured relationship rule. Any
    /// additional route targeting a protected backend without a rule is refused
    /// at startup, on Registry reload, and at request time (`N6`).
    protected_backends: Mutex<BTreeSet<BackendName>>,
}

/// A validated replacement held across the Registry guard commit. Dropping
/// this value before publication leaves the live bindings unchanged.
pub(super) struct StagedBindings<'a> {
    current: MutexGuard<'a, BTreeSet<BackendName>>,
    next: BTreeSet<BackendName>,
}

impl StagedBindings<'_> {
    pub(super) fn publish(mut self) {
        *self.current = self.next;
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
    pub(crate) tool_effect: Effect,
    pub(crate) trace_id: &'a TraceId,
    pub(crate) now: UnixMillis,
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
        store: Box<dyn RelationshipStorePort + Send>,
        tenant: Namespace,
        store_id: StoreId,
        routes: BTreeMap<RouteId, RelationshipRouteRule>,
    ) -> Self {
        let adapter = adapter.bind_scope(tenant.clone(), store_id.clone());
        Self {
            adapter: Mutex::new(adapter),
            store: Mutex::new(store),
            tenant,
            store_id,
            routes,
            protected_backends: Mutex::new(BTreeSet::new()),
        }
    }

    /// Records the protected backends resolved from `registry` and verifies
    /// that every rule route exists and no sibling route targets a protected
    /// backend without a rule (`N6`).
    pub(crate) fn bind_registry(
        &self,
        registry: &tatarus_registry::Registry,
    ) -> Result<(), RelationshipRegistryError> {
        let mut protected = self
            .protected_backends
            .lock()
            .map_err(|_| RelationshipRegistryError::Poisoned(LockPoisoned))?;
        let mut missing = None;
        for route_id in self.routes.keys() {
            if let Some(entry) = registry.route(route_id) {
                protected.insert(entry.backend.clone());
            } else if missing.is_none() {
                missing = Some(route_id.clone());
            }
        }
        if let Some(route) = missing {
            return Err(RelationshipRegistryError::MissingRoute(route));
        }
        for entry in registry.routes() {
            if protected.contains(&entry.backend) && !self.routes.contains_key(&entry.id) {
                return Err(RelationshipRegistryError::UncoveredRoute {
                    route: entry.id.clone(),
                    backend: entry.backend.clone(),
                });
            }
        }
        Ok(())
    }

    /// Verifies that every route bound by this gate exists in `registry` and
    /// that no route in `registry` targets a protected backend without a rule,
    /// without mutating `protected_backends` on refusal (`N6`).
    pub(super) fn stage_registry(
        &self,
        registry: &tatarus_registry::Registry,
    ) -> Result<StagedBindings<'_>, RelationshipRegistryError> {
        let current = self
            .protected_backends
            .lock()
            .map_err(|_| RelationshipRegistryError::Poisoned(LockPoisoned))?;
        let mut backends = current.clone();
        for route_id in self.routes.keys() {
            let Some(entry) = registry.route(route_id) else {
                return Err(RelationshipRegistryError::MissingRoute(route_id.clone()));
            };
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
    /// Returns `Ok(())` when the route has no rule and targets an unprotected
    /// backend, when the call has no record on an optional-record route
    /// (`LIFE-051`), or when OpenFGA confirms both user relationship and
    /// task-scope membership (`POL-129`). Returns `Err(Refusal)` on denial
    /// (`403 PolicyDenied`)—including any unguarded route targeting a protected
    /// backend (`N6`)—or outage/poisoned lock (`503 DependencyUnavailable`).
    pub(crate) fn check(&self, input: &RelationshipCheckInput<'_>) -> Result<(), Refusal> {
        let Some(rule) = self.routes.get(input.route) else {
            let protected = self.protected_backends.lock().map_err(|_| {
                Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                    .with_trace(input.trace_id.clone())
                    .with_retry_after_secs(1)
            })?;
            if protected.contains(input.backend) {
                return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                    .with_trace(input.trace_id.clone()));
            }
            return Ok(());
        };
        let record = match input.arguments.get(&rule.record_arg) {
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
                Some(parsed)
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
            None => None,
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

        // Fixed lock ordering: adapter first, store second.
        let mut adapter = self.adapter.lock().map_err(|_| {
            Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                .with_trace(input.trace_id.clone())
                .with_retry_after_secs(1)
        })?;
        let mut store = self.store.lock().map_err(|_| {
            Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                .with_trace(input.trace_id.clone())
                .with_retry_after_secs(1)
        })?;

        match adapter.evaluate(&query, &mut **store, input.now) {
            RelationshipOutcome::Allowed { .. } | RelationshipOutcome::Skipped { .. } => Ok(()),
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
