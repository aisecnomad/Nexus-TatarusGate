//! Signed Registry snapshot and real owner ceremony shared by Engine tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tatarus-approval/tests/common/owner_grant.rs"]
mod owner;

use std::sync::Arc;
use tatarus_approval::{
    GrantError, VerifiedTaskGrant, issue_workflow_grant, record_attestation_bytes,
};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, FieldOrigin,
    GrantBound, GrantClause, GrantIssuer, GrantSelector, GrantSource, Namespace, PersonId,
    ResourceUri, RouteId, ScopeName, SignedTaskGrant, SpiffeId, Subject, TaskGrant, TicketId,
    ToolName, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_registry::{
    BackendEntry, Registry, RegistryFile, RouteBehaviour, RouteEntry, SourceLabels, ToolEntry,
    WorkflowEntry, WorkflowInput, pin::pin_tool_definition,
};

pub(crate) fn audience() -> ResourceUri {
    ResourceUri::parse("https://mcp.corp.example/payments").unwrap()
}

pub(crate) fn clause(argument: &str, bound: GrantBound) -> GrantClause {
    GrantClause {
        selector: GrantSelector::Tool {
            backend: BackendName::parse("stripe-mcp").unwrap(),
            tool: ToolName::parse("issue_refund").unwrap(),
        },
        argument: argument.to_owned(),
        bound,
    }
}

/// The actor every grant of these tests names.
pub(crate) fn actor() -> SpiffeId {
    SpiffeId::parse("spiffe://corp.example/ns/payments/sa/billing-agent").unwrap()
}

/// A second registered agent of the same team, which no grant names.
pub(crate) fn other_actor() -> SpiffeId {
    SpiffeId::parse("spiffe://corp.example/ns/payments/sa/helper-agent").unwrap()
}

fn tool_named(clauses: &[GrantClause]) -> ToolName {
    clauses
        .iter()
        .find_map(|clause| match &clause.selector {
            GrantSelector::Tool { tool, .. } => Some(tool.clone()),
            GrantSelector::Class(_) => None,
        })
        .unwrap_or_else(|| ToolName::parse("issue_refund").unwrap())
}

fn refund_tool(
    name: ToolName,
    classes: &ActionClasses,
    effect: Effect,
    record_argument: Option<&str>,
) -> ToolEntry {
    let definition = tatarus_canon::from_serde_json(&serde_json::json!({
        "name": name.as_str(),
        "description": "Refund",
        "inputSchema": {"type":"object"}
    }))
    .unwrap();
    let pin = pin_tool_definition(&definition).unwrap();
    let mut tool = ToolEntry::new(
        name,
        definition,
        pin,
        ScopeName::parse("payments:write").unwrap(),
    )
    .with_action_classes(classes.iter().collect())
    .with_effect(effect);
    tool.preview_supported = Some(true);
    tool.backend_enforces_preview_digest = true;
    tool.record_argument = record_argument.map(str::to_owned);
    tool
}

/// Gives the Registry file the payments backend with its one tool, and the
/// first agent the right to call it.
fn payments(
    file: &mut RegistryFile,
    tool_name: ToolName,
    classes: &ActionClasses,
    effect: Effect,
    record_argument: Option<&str>,
) {
    let agent = file.agents.first_mut().unwrap();
    agent.name = BackendName::parse("billing-agent").unwrap();
    *agent = agent
        .clone()
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(AutonomyLevel::L3);
    let mut backend = BackendEntry::new(
        BackendName::parse("stripe-mcp").unwrap(),
        Namespace::parse("payments").unwrap(),
        SpiffeId::parse("spiffe://corp.example/ns/payments/sa/stripe-mcp").unwrap(),
        "payments.corp.example:443",
        audience(),
    )
    .with_agentic(false)
    .with_trust_tier(TrustTier::new(1).unwrap());
    let tool = refund_tool(tool_name, classes, effect, record_argument);
    agent.grants.push(tatarus_registry::Grant {
        backend: backend.name.clone(),
        scopes: vec![tool.scope.clone()],
    });
    backend.tools.push(tool);
    file.backends.push(backend);
}

pub(crate) fn grant(
    txn: &Txn,
    sub: &str,
    now: UnixMillis,
    classes: &ActionClasses,
    effect: Effect,
    record_argument: Option<&str>,
    clauses: Vec<GrantClause>,
) -> (VerifiedTaskGrant, Arc<Registry>) {
    let tool_name = tool_named(&clauses);
    let (grant, registry) = owner::owner_grant_with_registry(
        txn,
        &Subject::parse(sub).unwrap(),
        &actor(),
        now,
        clauses,
        |file| payments(file, tool_name, classes, effect, record_argument),
    );
    (grant, Arc::new(registry))
}

/// The route of a [`routed`] Registry.
pub(crate) fn route_id() -> RouteId {
    RouteId::parse("payments-route").unwrap()
}

/// The Registry of [`grant`] with one route to the payments backend that signs
/// `behaviour`. With `batched`, the refund tool is instead recorded as a read
/// that opted into the bounded read profile.
pub(crate) fn routed(
    txn: &Txn,
    sub: &str,
    now: UnixMillis,
    behaviour: RouteBehaviour,
    batched: bool,
) -> (VerifiedTaskGrant, Arc<Registry>) {
    let (classes, effect) = if batched {
        (ActionClass::InternalRecord, Effect::ReadOnly)
    } else {
        (ActionClass::FinancialTransaction, Effect::Additive)
    };
    let classes = ActionClasses::from_recorded(Some(&[classes]));
    let (grant, registry) = owner::owner_grant_with_registry(
        txn,
        &Subject::parse(sub).unwrap(),
        &actor(),
        now,
        vec![clause("amount_usd", GrantBound::Unbounded)],
        |file| {
            let name = ToolName::parse("issue_refund").unwrap();
            payments(file, name, &classes, effect, None);
            if batched {
                let tool = file.backends.last_mut().unwrap().tools.first_mut().unwrap();
                *tool = tool
                    .clone()
                    .with_idempotent(true)
                    .with_output_zone(DataZone::Zone2)
                    .with_source_labels(SourceLabels::new(false, false))
                    .with_batched_reads();
            }
            file.routes.push(
                RouteEntry::new(
                    route_id(),
                    Namespace::parse("payments").unwrap(),
                    BackendName::parse("stripe-mcp").unwrap(),
                    false,
                )
                .with_behaviour(behaviour),
            );
        },
    );
    (grant, Arc::new(registry))
}

/// A registered workflow, the system of record that vouches for its fields,
/// and the Registry that names both.
pub(crate) struct Workflow {
    pub(crate) id: SpiffeId,
    pub(crate) key: SigningKey,
    pub(crate) record_key: SigningKey,
    pub(crate) registry: Arc<Registry>,
}

/// The second tool of the payments backend in a [`workflow`] Registry.
pub(crate) const OTHER_TOOL: &str = "void_refund";

/// The Registry of [`grant`] with one workflow in it, reviewed to bind
/// `arguments` of the refund tool, and of a second tool beside it, to fields
/// the system of record keeps. A second agent stands beside the one a grant
/// names.
pub(crate) fn workflow(
    txn: &Txn,
    sub: &str,
    now: UnixMillis,
    classes: &ActionClasses,
    effect: Effect,
    record_argument: Option<&str>,
    arguments: &[&str],
) -> Workflow {
    let id = SpiffeId::parse("spiffe://corp.example/ns/finance/sa/refund-workflow").unwrap();
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let record_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let tool_name = ToolName::parse("issue_refund").unwrap();
    // The owner's grant is the ceremony the shared fixture runs to make a
    // Registry. It is dropped: the grant under test is the workflow's.
    let (_owner_grant, registry) = owner::owner_grant_with_registry(
        txn,
        &Subject::parse(sub).unwrap(),
        &actor(),
        now,
        vec![clause("memo", GrantBound::Unbounded)],
        |file| {
            payments(file, tool_name.clone(), classes, effect, record_argument);
            let other_tool = ToolName::parse(OTHER_TOOL).unwrap();
            file.backends.last_mut().unwrap().tools.push(refund_tool(
                other_tool.clone(),
                classes,
                effect,
                record_argument,
            ));
            let mut helper = file.agents.first().unwrap().clone();
            helper.name = BackendName::parse("helper-agent").unwrap();
            helper.spiffe_id = other_actor();
            helper.resource =
                ResourceUri::parse("https://agents.eval.example/helper-agent").unwrap();
            file.agents.push(helper);
            file.workflows.push(WorkflowEntry {
                spiffe_id: id.clone(),
                public_key: key.public_key(),
                provenance_key: record_key.public_key(),
                review_digest: sha256(b"review of the refund workflow and its fields"),
                authors: vec![PersonId::parse("person:workflow-author").unwrap()],
                may_issue_task_grants: [&tool_name, &other_tool]
                    .into_iter()
                    .flat_map(|tool| {
                        arguments.iter().map(|argument| WorkflowInput {
                            backend: BackendName::parse("stripe-mcp").unwrap(),
                            tool: tool.clone(),
                            argument: (*argument).to_owned(),
                            field: format!("refund_{argument}"),
                            origin: FieldOrigin::SystemOfRecord,
                        })
                    })
                    .collect(),
            });
        },
    );
    Workflow {
        id,
        key,
        record_key,
        registry: Arc::new(registry),
    }
}

impl Workflow {
    /// The subject of a grant this workflow may sign for `clauses`.
    pub(crate) fn subject(
        &self,
        txn: &Txn,
        sub: &str,
        issued_at: UnixMillis,
        expires_at: UnixMillis,
        clauses: Vec<GrantClause>,
    ) -> TaskGrant {
        TaskGrant {
            txn: txn.clone(),
            sub: Subject::parse(sub).unwrap(),
            actor: actor(),
            registry_digest: *self.registry.digest(),
            issuer: GrantIssuer::Workflow {
                workflow: self.id.clone(),
                record: sha256(b"refund case 184"),
                sources: clauses
                    .iter()
                    .map(|clause| GrantSource {
                        field: format!("refund_{}", clause.argument),
                        origin: FieldOrigin::SystemOfRecord,
                    })
                    .collect(),
            },
            issued_at,
            expires_at,
            nonce: TicketId::from_random([7; 16]),
            clauses,
        }
    }

    /// Signs `subject` as the system of record and then as the workflow.
    pub(crate) fn sign(
        &self,
        subject: TaskGrant,
        now: UnixMillis,
    ) -> Result<SignedTaskGrant, GrantError> {
        let attestation = self
            .record_key
            .sign(&record_attestation_bytes(&subject)?)
            .unwrap();
        issue_workflow_grant(subject, attestation, &self.key, &self.registry, now)
    }
}

pub(crate) fn fixture(
    txn: &Txn,
    sub: &str,
    classes: &ActionClasses,
    effect: Effect,
) -> (VerifiedTaskGrant, Arc<Registry>) {
    grant(
        txn,
        sub,
        UnixMillis(1_800_000_000_000),
        classes,
        effect,
        None,
        vec![
            clause("amount_usd", GrantBound::Unbounded),
            clause("memo", GrantBound::Unbounded),
        ],
    )
}
