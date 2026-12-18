//! Signed fixtures for the security benchmark and its integration tests.
#![allow(clippy::unwrap_used)]

#[path = "../../../tatarus-approval/tests/common/owner_grant.rs"]
mod owner;

use std::sync::Arc;
use tatarus_approval::VerifiedTaskGrant;
use tatarus_canon::Value;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, GrantBound, GrantClause,
    GrantSelector, Namespace, ResourceUri, ScopeName, SpiffeId, Subject, ToolName, TrustTier, Txn,
    UnixMillis,
};
use tatarus_engine::RecordCheck;
use tatarus_policy::Tool;
use tatarus_registry::{BackendEntry, Grant, Registry, ToolEntry, pin::pin_tool_definition};

pub(crate) const NOW: UnixMillis = UnixMillis(1_700_000_000_000);
const SUBJECT: &str = "usr_0123456789abcdef";

pub(crate) struct RefundRecords;

impl RecordCheck for RefundRecords {
    fn related(&self, sub: &Subject, tool: &Tool, record: &Value, _: UnixMillis) -> bool {
        sub.as_str() == SUBJECT
            && tool.backend.as_str() == "payments"
            && tool.name.as_str() == "refund"
            && record.as_str() == Some("184")
    }
}

// The owner authorizes a broad task so the tests can isolate the additional
// restrictions of the registered tree grant (destination and amount cap).
pub(crate) fn authority(
    txn: &Txn,
    classes: &ActionClasses,
) -> (VerifiedTaskGrant, Arc<Registry>, ResourceUri) {
    authority_with_extra_args(txn, classes, &[])
}

pub(crate) fn authority_with_extra_args(
    txn: &Txn,
    classes: &ActionClasses,
    extra_args: &[&str],
) -> (VerifiedTaskGrant, Arc<Registry>, ResourceUri) {
    let sink = classes.contains(ActionClass::ExternalSink);
    let (backend, tool, scope, tier, base_arguments): (_, _, _, _, &[&str]) = if sink {
        ("webhook", "send", "webhook:send", 3, &["url", "body"])
    } else {
        (
            "payments",
            "refund",
            "payments:refund",
            1,
            &["order_id", "destination", "amount_cents"],
        )
    };
    let audience = ResourceUri::parse(&format!("https://{backend}.prod.example/mcp")).unwrap();
    let backend_name = BackendName::parse(backend).unwrap();
    let tool_name = ToolName::parse(tool).unwrap();
    let clauses = base_arguments
        .iter()
        .chain(extra_args.iter())
        .map(|&argument| GrantClause {
            selector: GrantSelector::Tool {
                backend: backend_name.clone(),
                tool: tool_name.clone(),
            },
            argument: argument.to_owned(),
            bound: if argument == "order_id" {
                GrantBound::Equals(r#""184""#.into())
            } else {
                GrantBound::Unbounded
            },
        })
        .collect();
    let (grant, registry) = owner::owner_grant_with_registry(
        txn,
        &Subject::parse(SUBJECT).unwrap(),
        &SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
        NOW,
        clauses,
        |file| {
            let agent = file.agents.first_mut().unwrap();
            agent.name = BackendName::parse("refund-bot").unwrap();
            *agent = agent
                .clone()
                .with_trust_tier(TrustTier::new(1).unwrap())
                .with_autonomy_level(AutonomyLevel::L3);
            let mut entry = BackendEntry::new(
                backend_name,
                Namespace::parse("finance").unwrap(),
                SpiffeId::parse(&format!("spiffe://prod.example/ns/finance/sa/{backend}")).unwrap(),
                format!("{backend}.prod.example:443"),
                audience.clone(),
            )
            .with_agentic(false)
            .with_trust_tier(TrustTier::new(tier).unwrap());
            let definition = tatarus_canon::from_serde_json(&serde_json::json!({
                "name": tool,
                "description": tool,
                "inputSchema": {"type":"object"}
            }))
            .unwrap();
            let pin = pin_tool_definition(&definition).unwrap();
            let mut registered =
                ToolEntry::new(tool_name, definition, pin, ScopeName::parse(scope).unwrap())
                    .with_action_classes(classes.iter().collect())
                    .with_effect(Effect::Additive);
            registered.preview_supported = Some(true);
            registered.backend_enforces_preview_digest = true;
            if !sink {
                registered.record_argument = Some("order_id".to_owned());
            }
            agent.grants.push(Grant {
                backend: entry.name.clone(),
                scopes: vec![registered.scope.clone()],
            });
            entry.tools.push(registered);
            file.backends.push(entry);
        },
    );
    (grant, Arc::new(registry), audience)
}
