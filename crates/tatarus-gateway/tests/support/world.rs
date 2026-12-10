//! A deployment's signed inputs, built the way their tools build them: trust
//! roots naming two people who sign policy and review the Registry, the
//! gateway's node audit key certified under the same roots, a platform
//! policy bundle through the publish-time proofs, and a Registry with one
//! payments backend whose refund tool is a financial transaction and whose
//! receipt tool is an external sink.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_canon::{Limits, parse};
use tatarus_core::{
    ActionClass, BackendName, Effect, Namespace, PersonId, ResourceUri, ScopeName, SpiffeId,
    ToolName, TrustDomain,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey};
use tatarus_pap::bundle::SignPlatformRequest;
use tatarus_pap::{
    TeamBundleEntry, TeamInventory, generate_policy_schema_from_backends, sign_platform_bundle,
};
use tatarus_policy::BundleVersion;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, BackendEntry, CumulativeLimit, RegistryFile, ToolEntry, sign_registry,
};
use tatarus_trust::{Role, TrustSigner};

use super::wal::NodePki;
use super::{DOMAIN, now};

pub const TEAM: &str = r#"
    @id("allow-refund")
    permit (principal, action, resource)
    when { principal.namespace == "finance" && resource.namespace == "finance" };
"#;

pub const FLOOR: &str = r#"
    @id("block-over-1000")
    forbid (principal, action, resource)
    when {
        if context.input has amount_usd then
            context.input.amount_usd.greaterThan(decimal("1000.0000"))
        else
            true
    };

    @id("over-500-needs-approval")
    @effect("require_approval")
    @approvers("self")
    @code_mode("entry")
    forbid (principal, action == Tatarus::Action::"tools/call", resource)
    when {
        if context.input has amount_usd then
            context.input.amount_usd.greaterThan(decimal("500.0000"))
        else
            true
    }
    unless { context.approved_rules.contains("platform::over-500-needs-approval") };
"#;

pub struct Keys {
    pub pki: NodePki,
    pub alice: SigningKey,
    pub bob: SigningKey,
}

pub fn keys() -> Keys {
    keys_with(true)
}

/// Two people who sign policy and review the Registry, and the gateway's
/// node audit key, certified under the same trust roots; its chain carries
/// its custody attestation only when `attested`.
pub fn keys_with(attested: bool) -> Keys {
    let day = Duration::from_secs(86_400);
    let alice = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bob = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let signer = |person: &str, key: &SigningKey| TrustSigner {
        subject: PersonId::parse(person).unwrap(),
        key: key.public_key(),
        roles: BTreeSet::from([Role::PolicySigner, Role::RegistryReviewer]),
        not_after: now().plus(day),
    };
    let pki = NodePki::issue(
        &gateway_id(),
        vec![
            signer("person:alice01", &alice),
            signer("person:bob0002", &bob),
        ],
        attested,
    );
    Keys { pki, alice, bob }
}

pub fn gateway_id() -> SpiffeId {
    SpiffeId::parse("spiffe://corp.example/ns/tatarus-system/sa/gateway").unwrap()
}

pub fn payments_backend() -> BackendEntry {
    let definition = parse(
        br#"{"name":"issue_refund","description":"Refund a customer charge",
            "inputSchema":{"type":"object","required":["invoice_id"],
            "properties":{"invoice_id":{"type":"string"},"amount_usd":{"type":"number"}}}}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    let pin = pin_tool_definition(&definition).unwrap();
    let mut tool = ToolEntry::new(
        ToolName::parse("issue_refund").unwrap(),
        definition,
        pin,
        ScopeName::parse("payments:refund").unwrap(),
    )
    .with_action_classes(vec![ActionClass::FinancialTransaction])
    .with_effect(Effect::Additive);
    // A per-call threshold on a financial tool needs a velocity limit too
    // (`POL-123`).
    tool.cumulative_limit = Some(CumulativeLimit {
        argument: "amount_usd".to_owned(),
        window_secs: 86_400,
        max_minor_units: 1_000_000,
    });
    // A financial tool states whether it has a preview (`REG` rules).
    tool.preview_supported = Some(false);
    let mut backend = BackendEntry::new(
        BackendName::parse("payments-mcp").unwrap(),
        Namespace::parse("finance").unwrap(),
        SpiffeId::parse("spiffe://corp.example/ns/finance/sa/payments-mcp").unwrap(),
        "payments.internal:8443",
        ResourceUri::parse("https://payments.internal/mcp").unwrap(),
    );
    backend.tools.push(tool);
    backend.tools.push(receipt_tool());
    backend
}

/// A tool that e-mails a receipt to a customer: an external sink.
fn receipt_tool() -> ToolEntry {
    let definition = parse(
        br#"{"name":"send_receipt","description":"E-mail a receipt to the customer",
            "inputSchema":{"type":"object","required":["invoice_id","note"],
            "properties":{"invoice_id":{"type":"string"},"note":{"type":"string"},
            "amount_usd":{"type":"number"}}}}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    let pin = pin_tool_definition(&definition).unwrap();
    ToolEntry::new(
        ToolName::parse("send_receipt").unwrap(),
        definition,
        pin,
        ScopeName::parse("payments:notify").unwrap(),
    )
    .with_action_classes(vec![ActionClass::ExternalSink])
    .with_effect(Effect::Additive)
}

/// A platform bundle through the publish-time proofs, signed by `signers`.
pub fn bundle(keys: &Keys, signers: &[&dyn Signer]) -> Envelope {
    let roots = &keys.pki.roots;
    let backend = payments_backend();
    let schema = generate_policy_schema_from_backends(&[&backend]).unwrap();
    let inventory =
        TeamInventory::from_owned_backends([(Namespace::parse("finance").unwrap(), backend)]);
    sign_platform_bundle(SignPlatformRequest {
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        version: BundleVersion(1),
        schema: &schema,
        floor_cedar: FLOOR.to_owned(),
        teams: vec![TeamBundleEntry {
            namespace: Namespace::parse("finance").unwrap(),
            cedar: TEAM.to_owned(),
        }],
        previous_floor: None,
        floor_exceptions: Vec::new(),
        inventory: &inventory,
        recorded_corpus: &[],
        roots,
        signers,
        as_of: now(),
    })
    .unwrap()
    .0
}

/// The Registry with the payments backend, signed by both reviewers. Its
/// refund tool is high-impact (a financial transaction).
pub fn registry(keys: &Keys) -> Envelope {
    registry_with(keys, Vec::new())
}

/// The same Registry, with `agents` in it.
pub fn registry_with(keys: &Keys, agents: Vec<AgentEntry>) -> Envelope {
    let mut file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), now())
        .with_backend(payments_backend());
    for agent in agents {
        file = file.with_agent(agent);
    }
    sign_registry(&file, &[&keys.alice, &keys.bob]).unwrap()
}
