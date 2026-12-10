//! Routes, audiences and tools from the signed Registry
//! (`tatarus-registry`).
//!
//! The Registry is loaded once, at start-up, from its signed envelope: the
//! signatures of two Registry reviewers are checked against the pinned trust
//! roots and its version against the rollback guard, and the gateway does
//! not start on any failure. A route's audience is the `resource` of the
//! backend the Registry binds the route to, never a value from the request.

use tatarus_core::{RouteId, ToolName};
use tatarus_pep::{Target, TargetKind};
use tatarus_registry::Registry;

use crate::ports::{Catalog, RouteFacts, ToolFacts};

/// The [`Catalog`] over a verified [`Registry`].
#[derive(Debug)]
pub struct RegistryCatalog {
    registry: Registry,
}

impl RegistryCatalog {
    /// A catalog over `registry`, already verified by [`Registry::load`].
    #[must_use]
    pub const fn new(registry: Registry) -> Self {
        Self { registry }
    }

    /// The Registry's version, written into every dispatch intent.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.registry.version()
    }

    /// The Registry.
    #[must_use]
    pub const fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Whether any tool the Registry lists is high-impact, so that its
    /// dispatch intents are high-impact WAL statements, which only a key of
    /// attested hardware custody may sign.
    #[must_use]
    pub fn has_high_impact_tool(&self) -> bool {
        self.registry.backends().iter().any(|backend| {
            let kind = if self.registry.spends_a_hop(&backend.resource) {
                TargetKind::Agent
            } else {
                TargetKind::Tool
            };
            backend.tools.iter().any(|tool| {
                Target {
                    kind,
                    classes: tool.action_classes(),
                    effect: tool.effect(),
                }
                .is_high_impact()
            })
        })
    }
}

impl Catalog for RegistryCatalog {
    fn route(&self, route: &RouteId) -> Option<RouteFacts> {
        let entry = self.registry.route(route)?;
        let backend = self.registry.backend_by_name(&entry.backend)?;
        Some(RouteFacts {
            route: entry.id.clone(),
            namespace: entry.namespace.clone(),
            backend: entry.backend.clone(),
            audience: backend.resource.clone(),
        })
    }

    fn tool(&self, route: &RouteFacts, tool: &ToolName) -> Option<ToolFacts> {
        let entry = self.registry.tool(&route.backend, tool)?;
        // A backend the Registry marks agentic is an agent: calling it
        // starts a new delegation and spends a hop.
        let kind = if self.registry.spends_a_hop(&route.audience) {
            TargetKind::Agent
        } else {
            TargetKind::Tool
        };
        Some(ToolFacts {
            name: entry.name.clone(),
            target: Target {
                kind,
                classes: entry.action_classes(),
                effect: entry.effect(),
            },
            scope: entry.scope.clone(),
            pin: entry.pin.digest,
        })
    }
}
