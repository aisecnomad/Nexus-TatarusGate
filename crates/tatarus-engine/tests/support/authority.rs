//! Signed Registry snapshot and real owner ceremony shared by Engine tests.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../../tatarus-approval/tests/common/owner_grant.rs"]
mod owner;

use std::sync::Arc;
use tatarus_approval::VerifiedTaskGrant;
use tatarus_core::{
    ActionClasses, AutonomyLevel, BackendName, Effect, GrantBound, GrantClause, GrantSelector,
    Namespace, ResourceUri, ScopeName, SpiffeId, Subject, ToolName, TrustTier, Txn, UnixMillis,
};
use tatarus_registry::{BackendEntry, Registry, ToolEntry, pin::pin_tool_definition};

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

pub(crate) fn grant(
    txn: &Txn,
    sub: &str,
    now: UnixMillis,
    classes: &ActionClasses,
    effect: Effect,
    record_argument: Option<&str>,
    clauses: Vec<GrantClause>,
) -> (VerifiedTaskGrant, Arc<Registry>) {
    let actor = SpiffeId::parse("spiffe://corp.example/ns/payments/sa/billing-agent").unwrap();
    let tool_name = clauses
        .iter()
        .find_map(|clause| match &clause.selector {
            GrantSelector::Tool { tool, .. } => Some(tool.clone()),
            _ => None,
        })
        .unwrap_or_else(|| ToolName::parse("issue_refund").unwrap());
    let (grant, registry) = owner::owner_grant_with_registry(
        txn,
        &Subject::parse(sub).unwrap(),
        &actor,
        now,
        clauses,
        |file| {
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
            let definition = tatarus_canon::from_serde_json(&serde_json::json!({
                "name": tool_name.as_str(),
                "description": "Refund",
                "inputSchema": {"type":"object"}
            }))
            .unwrap();
            let pin = pin_tool_definition(&definition).unwrap();
            let mut tool = ToolEntry::new(
                tool_name,
                definition,
                pin,
                ScopeName::parse("payments:write").unwrap(),
            )
            .with_action_classes(classes.iter().collect())
            .with_effect(effect);
            tool.preview_supported = Some(true);
            tool.backend_enforces_preview_digest = true;
            tool.record_argument = record_argument.map(str::to_owned);
            agent.grants.push(tatarus_registry::Grant {
                backend: backend.name.clone(),
                scopes: vec![tool.scope.clone()],
            });
            backend.tools.push(tool);
            file.backends.push(backend);
        },
    );
    (grant, Arc::new(registry))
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
