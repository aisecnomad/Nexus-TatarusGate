//! Shared cryptographic, Registry, and policy test fixtures for `tatarus-pap`.

#![allow(dead_code)]

use std::collections::BTreeSet;

use serde_json::json;
use tatarus_canon::{Limits, parse};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, EnforcementMode,
    KeyCustody, Namespace, PersonId, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    TaintFlags, TaintView, ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, SigningKey, sha256};
use tatarus_policy::{
    CallContext, DecisionInput, PolicyAction, Principal, Tool, VerifiedApprovals,
};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{BackendEntry, CumulativeLimit, SourceLabels, ToolEntry};
use tatarus_trust::{Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner};

pub(crate) const NOW_MS: i64 = 1_800_000_000_000;

pub(crate) struct PapKeyring {
    pub(crate) trust_domain: TrustDomain,
    pub(crate) roots: TrustRoots,
    pub(crate) roots_bytes: Vec<u8>,
    pub(crate) roots_digest: Sha256Digest,
    pub(crate) alice: SigningKey,
    pub(crate) alice_second_key: SigningKey,
    pub(crate) bob: SigningKey,
    pub(crate) eve_kill_only: SigningKey,
}

pub(crate) fn make_keyring() -> PapKeyring {
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let root_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let alice = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let alice_second_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bob = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let eve_kill_only = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    let not_before = UnixMillis(NOW_MS.saturating_sub(86_400_000));
    let not_after = UnixMillis(NOW_MS.saturating_add(86_400_000));

    let doc = TrustRootsDocument::new(
        trust_domain.clone(),
        1,
        KeyCustody::Hardware,
        vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root_key.public_key().clone(),
            not_before,
            not_after,
        }],
        vec![
            TrustSigner {
                subject: PersonId::parse("person:alice01").unwrap(),
                key: alice.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:alice01").unwrap(),
                key: alice_second_key.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:bob0002").unwrap(),
                key: bob.public_key().clone(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:eve0003").unwrap(),
                key: eve_kill_only.public_key().clone(),
                roles: BTreeSet::from([Role::KillOperator]),
                not_after,
            },
        ],
    );

    let roots_bytes = doc.to_canonical_bytes().unwrap();
    let roots_digest = sha256(&roots_bytes);
    let roots = TrustRoots::load(&roots_bytes, &roots_digest).unwrap();

    PapKeyring {
        trust_domain,
        roots,
        roots_bytes,
        roots_digest,
        alice,
        alice_second_key,
        bob,
        eve_kill_only,
    }
}

pub(crate) fn make_payments_backend(with_velocity_limit: bool) -> BackendEntry {
    let raw_def = br#"{
        "name": "issue_refund",
        "description": "Refund a customer charge",
        "inputSchema": {
            "type": "object",
            "required": ["invoice_id"],
            "properties": {
                "invoice_id": { "type": "string" },
                "amount_usd": { "type": "number" },
                "amount": { "type": "number" },
                "currency": { "type": "string" },
                "expedite": { "type": "boolean" },
                "retry_count": { "type": "integer" }
            }
        }
    }"#;
    let def_val = parse(raw_def, &Limits::DEFAULT).unwrap();
    let pin = pin_tool_definition(&def_val).unwrap();
    let mut tool = ToolEntry::new(
        ToolName::parse("issue_refund").unwrap(),
        def_val,
        pin,
        ScopeName::parse("payments:refund").unwrap(),
    )
    .with_action_classes(vec![ActionClass::FinancialTransaction])
    .with_effect(Effect::Additive)
    .with_source_labels(SourceLabels::new(false, true))
    .with_output_zone(DataZone::Zone2)
    .with_idempotent(true);
    tool.idempotency_key_argument = Some("invoice_id".to_owned());
    tool.preview_supported = Some(true);
    if with_velocity_limit {
        tool.cumulative_limit = Some(CumulativeLimit {
            argument: "amount_usd".to_owned(),
            window_secs: 3600,
            max_minor_units: 500_000,
        });
    }

    let mut entry = BackendEntry::new(
        BackendName::parse("payments-mcp").unwrap(),
        Namespace::parse("finance").unwrap(),
        SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/payments-mcp").unwrap(),
        "payments.internal:8443",
        ResourceUri::parse("https://payments.internal/mcp").unwrap(),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_agentic(false);
    entry.tools.push(tool);
    entry
}

pub(crate) fn make_refund_input(amount_decimal: &str) -> DecisionInput {
    let tier_1 = TrustTier::new(1).unwrap();
    DecisionInput {
        dispatch: None,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/refund-agent")
                .unwrap(),
            entry: BackendName::parse("refund-agent").unwrap(),
            trust_tier: tier_1,
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("payments-mcp").unwrap(),
            name: ToolName::parse("issue_refund").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::Additive,
            server_trust_tier: tier_1,
            agentic: false,
        },
        context: CallContext {
            sub: Subject::parse("usr_0123456789abcdef").unwrap(),
            scope: BTreeSet::from([ScopeName::parse("payments:refund").unwrap()]),
            tree: TaintView::Known(TaintFlags {
                untrusted_content: false,
                sensitive_data: true,
            }),
            input: json!({
                "invoice_id": "inv-001",
                "amount_usd": { "__extn": { "fn": "decimal", "arg": amount_decimal } }
            }),
            arg_zones: json!({
                "invoice_id": 1,
                "amount_usd": 1
            }),
            task_grant: Default::default(),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}
