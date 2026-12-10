//! Decisions by `tatarus-engine`, with the policy store from a signed bundle.
//!
//! At start-up the platform policy bundle envelope is verified twice over:
//! `tatarus-pap`'s `EngineBundleLoader` checks the two policy signers
//! against the pinned trust roots, the trust domain, the annotation
//! semantics, the rollback guard and the platform floor's monotonicity, and
//! the gateway then builds its own [`PolicyStore`] from the same verified
//! document (the loader keeps its store, and the Engine takes one by value).
//! Any failure stops the gateway from starting.
//!
//! Each `tools/call` is then decided by [`DecisionEngine::evaluate_call`]
//! with the Registry's facts about the tool and its input schema, the
//! verified token's tree, subject, hop budget and scope, and the canonical
//! arguments of the call.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use tatarus_core::{
    AutonomyLevel, BackendName, EnforcementMode, KeyCustody, Namespace, OperationId, Outcome,
    TaintView, TicketId, ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{HmacKey, Secret};
use tatarus_engine::{
    BudgetLedger, BudgetPolicy, DecisionEngine, EngineCallRequest, NoOpAdvisor, OutageShare,
    ProvenanceRules,
};
use tatarus_inspection::{ArgZoneIndex, WorkloadIsolation};
use tatarus_pap::{
    EngineBundleLoader, PolicyBundleKind, TeamBundleEntry, verify_policy_bundle_envelope,
};
use tatarus_pep::{Caller, EchoedTag, EngineAnswer, Port, PortFailure};
use tatarus_policy::{
    BundleSource, BundleVersion, PlatformFloor, PolicyAction, PolicySchema, PolicyStore, Principal,
    TeamPolicy, Tool, VerifiedApprovals,
};
use tatarus_schema::CompiledSchema;
use tatarus_trust::TrustRoots;

use super::registry::RegistryCatalog;
use crate::ports::{Decision, DecisionRequest, PolicyEngine};

/// Why the policy bundle could not be loaded. The messages are fixed.
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// The envelope did not verify, was rolled back, or failed a policy
    /// check.
    #[error("the policy bundle did not verify")]
    Rejected,
    /// The bundle is a team bundle, not the platform bundle.
    #[error("the policy bundle is not a platform bundle")]
    NotPlatform,
    /// A tool's input schema in the Registry could not be compiled.
    #[error("a Registry tool input schema could not be compiled")]
    Schema,
}

/// The verified platform bundle as a [`PolicyStore`], with its version.
#[derive(Debug)]
pub struct LoadedBundle {
    /// The store the Engine decides with.
    pub store: PolicyStore,
    /// The bundle version, written into each dispatch intent.
    pub version: u64,
    /// The namespaces with a team bundle.
    pub namespaces: Vec<Namespace>,
}

/// Verifies the platform bundle in `envelope_bytes` and builds its store.
///
/// # Errors
/// [`BundleError`] on any failure; the gateway refuses to start.
pub fn load_bundle(
    envelope_bytes: &[u8],
    trust_domain: &TrustDomain,
    roots: &TrustRoots,
    version_state: &Path,
    as_of: UnixMillis,
) -> Result<LoadedBundle, BundleError> {
    let mut loader = EngineBundleLoader::open(trust_domain.clone(), roots.clone(), version_state)
        .map_err(|_| BundleError::Rejected)?;
    loader
        .apply_envelope_bytes(envelope_bytes, as_of)
        .map_err(|_| BundleError::Rejected)?;
    let envelope: Envelope =
        tatarus_canon::parse_as(envelope_bytes, &tatarus_canon::Limits::DEFAULT)
            .map_err(|_| BundleError::Rejected)?;
    let (doc, _verified) = verify_policy_bundle_envelope(&envelope, roots, as_of)
        .map_err(|_| BundleError::Rejected)?;
    let PolicyBundleKind::Platform {
        floor_cedar, teams, ..
    } = doc.kind
    else {
        return Err(BundleError::NotPlatform);
    };
    let version = BundleVersion(doc.version);
    let schema = PolicySchema::parse(&doc.policy_schema).map_err(|_| BundleError::Rejected)?;
    let floor = PlatformFloor::load(&BundleSource {
        policies: &floor_cedar,
        version,
        schema: &schema,
        annotation_semantics: doc.annotation_semantics,
    })
    .map_err(|_| BundleError::Rejected)?;
    let mut namespaces = Vec::with_capacity(teams.len());
    let mut team_policies = Vec::with_capacity(teams.len());
    for TeamBundleEntry { namespace, cedar } in teams {
        let team = TeamPolicy::load(
            namespace.clone(),
            &BundleSource {
                policies: &cedar,
                version,
                schema: &schema,
                annotation_semantics: doc.annotation_semantics,
            },
        )
        .map_err(|_| BundleError::Rejected)?;
        namespaces.push(namespace);
        team_policies.push(team);
    }
    let store = PolicyStore::new(doc.trust_domain, floor, team_policies)
        .map_err(|_| BundleError::Rejected)?;
    Ok(LoadedBundle {
        store,
        version: doc.version,
        namespaces,
    })
}

/// The principal facts the Registry does not record per agent.
#[derive(Debug, Clone, Copy)]
pub struct PrincipalDefaults {
    /// Trust tier of every calling agent.
    pub trust_tier: TrustTier,
    /// Autonomy level of every calling agent.
    pub autonomy_level: AutonomyLevel,
    /// Custody of the platform's evaluation keys.
    pub key_custody: KeyCustody,
}

/// Entries of the per-call zone index. It holds no sighting today (see
/// `decide`), so the bound only matters once tool results are ingested.
const ZONE_INDEX_CAPACITY: usize = 64;

/// What the engine adapter keeps per tool: its compiled input schema.
type Schemas = BTreeMap<(BackendName, ToolName), CompiledSchema>;

struct State {
    engine: DecisionEngine,
}

/// The [`PolicyEngine`] over a [`DecisionEngine`].
pub struct EnginePolicy {
    state: Mutex<State>,
    catalog: std::sync::Arc<RegistryCatalog>,
    schemas: Schemas,
    tenant: String,
    defaults: PrincipalDefaults,
    zone_key: HmacKey,
    clock: std::sync::Arc<dyn tatarus_core::Clock>,
}

impl std::fmt::Debug for EnginePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnginePolicy")
            .field("tenant", &self.tenant)
            .field("tools", &self.schemas.len())
            .finish_non_exhaustive()
    }
}

impl EnginePolicy {
    /// An Engine deciding with `store`, for the tools of the Registry in
    /// `catalog`.
    ///
    /// # Errors
    /// [`BundleError::Schema`] when a tool's input schema does not compile.
    pub fn new(
        store: PolicyStore,
        catalog: std::sync::Arc<RegistryCatalog>,
        tenant: String,
        defaults: PrincipalDefaults,
        clock: std::sync::Arc<dyn tatarus_core::Clock>,
    ) -> Result<Self, BundleError> {
        let mut schemas = Schemas::new();
        for backend in catalog.registry().backends() {
            for tool in &backend.tools {
                let schema = input_schema(&tool.definition)?;
                schemas.insert((backend.name.clone(), tool.name.clone()), schema);
            }
        }
        let key: [u8; 32] =
            tatarus_crypto::random::random_array().map_err(|_| BundleError::Rejected)?;
        Ok(Self {
            state: Mutex::new(State {
                engine: DecisionEngine::new(store, BudgetLedger::new(BudgetPolicy::default())),
            }),
            catalog,
            schemas,
            tenant,
            defaults,
            zone_key: HmacKey::from_secret(&Secret::new(&key)),
            clock,
        })
    }
}

/// Compiles the `inputSchema` of a Registry tool definition; a tool without
/// one takes an empty object.
fn input_schema(definition: &tatarus_canon::Value) -> Result<CompiledSchema, BundleError> {
    let empty = tatarus_canon::parse(
        br#"{"type":"object","additionalProperties":false}"#,
        &tatarus_canon::Limits::DEFAULT,
    )
    .map_err(|_| BundleError::Schema)?;
    let schema = match definition {
        tatarus_canon::Value::Object(object) => object.get("inputSchema").unwrap_or(&empty),
        tatarus_canon::Value::Null
        | tatarus_canon::Value::Bool(_)
        | tatarus_canon::Value::Number(_)
        | tatarus_canon::Value::String(_)
        | tatarus_canon::Value::Array(_) => return Err(BundleError::Schema),
    };
    tatarus_schema::compile(schema, &tatarus_schema::Limits::DEFAULT)
        .map_err(|_| BundleError::Schema)
}

fn random_id<T>(parse: impl FnOnce([u8; 16]) -> T) -> Port<T> {
    tatarus_crypto::random::random_array()
        .map(parse)
        .map_err(|_| PortFailure::Unavailable)
}

impl PolicyEngine for EnginePolicy {
    fn decide(&self, request: &DecisionRequest<'_>) -> Port<Decision> {
        // The Engine decides about a workload acting in a tree: without
        // both there is nothing to evaluate.
        let (Some(token), Some(verified), Some(Caller::Workload { id, instance })) =
            (request.token, request.verified, request.caller)
        else {
            return Err(PortFailure::Malformed);
        };
        let Some(agent) = self.catalog.registry().agent_by_spiffe_id(id) else {
            return Err(PortFailure::Malformed);
        };
        let Some(backend) = self
            .catalog
            .registry()
            .backend_by_name(&request.route.backend)
        else {
            return Err(PortFailure::Malformed);
        };
        let key = (request.route.backend.clone(), request.tool.name.clone());
        let Some(schema) = self.schemas.get(&key) else {
            return Err(PortFailure::Malformed);
        };
        let operation_id = random_id(OperationId::from_random)?;
        let hold_ticket_id = random_id(TicketId::from_random)?;
        // The gateway ingests no tool result yet, so no tree has sightings to
        // index: each call gets an empty index bound to its own tree, and every
        // value it carries is unmatched (Zone 3 here, since the tree's taint is
        // Unknown). One index shared by every tree would let one tree's
        // sightings vouch for another's values once ingestion is wired; the
        // Engine refuses an index bound to any other tree or key.
        let zone_index = ArgZoneIndex::new(
            WorkloadIsolation::Ephemeral,
            ZONE_INDEX_CAPACITY,
            token.txn.clone(),
            &self.zone_key,
        );
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let State { engine } = &mut *state;
        let call = EngineCallRequest {
            tenant_id: &self.tenant,
            trace_id: request.trace_id,
            txn: &token.txn,
            principal: Principal {
                id: id.clone(),
                entry: agent.name.clone(),
                trust_tier: self.defaults.trust_tier,
                autonomy_level: self.defaults.autonomy_level,
            },
            action: PolicyAction::ToolsCall,
            tool: Tool {
                namespace: request.route.namespace.clone(),
                backend: request.route.backend.clone(),
                name: request.tool.name.clone(),
                classes: request.tool.target.classes.clone(),
                effect: request.tool.target.effect,
                server_trust_tier: backend.trust_tier(),
                agentic: backend.agentic(),
            },
            schema,
            raw_arguments_json: request.arguments_json,
            zone_index: &zone_index,
            zone_key: &self.zone_key,
            narrowed_arg_zones: None,
            provenance: ProvenanceRules::default(),
            sub: token.subject.clone(),
            pod: instance.clone(),
            scope: verified.scope.iter().cloned().collect::<BTreeSet<_>>(),
            tree_taint: TaintView::Unknown,
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: verified.hops_left,
            key_custody: self.defaults.key_custody,
            approved_rules: VerifiedApprovals::none(),
            estimated_budget_units: 1,
            outage_share: OutageShare::CONNECTED,
            consult_advisor: false,
            operation_id,
            target: request.tool.target.clone(),
            hold_ticket_id: Some(hold_ticket_id),
        };
        let output = engine.evaluate_call(&call, &mut NoOpAdvisor, self.clock.now());
        let reply = output.into_pep_reply(EchoedTag::from_wire(0));
        Ok(match reply.answer {
            EngineAnswer::Allow(allowed) => Decision::Allow {
                operation: allowed.operation,
            },
            EngineAnswer::Refuse(refusal) => Decision::Refuse(refusal),
            EngineAnswer::Pause(pending) => Decision::Pause(pending),
        })
    }

    fn close(&self, operation: &OperationId, outcome: Outcome) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = state.engine.close_operation(operation, outcome, None);
    }
}
