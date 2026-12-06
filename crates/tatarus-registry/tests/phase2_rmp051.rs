//! Phase 2 Registry feature set (`RMP-051`):
//! - `remote_saas_mcp` admission track (`SUP-044`, `SUP-046`, `SUP-048`, `SUP-050`, `SUP-051`, `SUP-052`)
//! - SPIRE registrations carrying OCI image digests (`SUP-047`, `SUP-048`)
//! - Gradual review expiry and two-person owner renewal (`MED-021..MED-027`)

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use tatarus_canon::{Limits, Value, canonical_bytes_of, parse_as};
use tatarus_core::{
    ActionClass, BackendName, DataZone, Effect, KeyCustody, Namespace, PersonId, ResourceUri,
    ScopeName, Sha256Digest, SpiffeId, ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, keymanager::RootKeyClass, sha256};
use tatarus_registry::pin::{Pin, pin_tool_definition};
use tatarus_registry::{
    AgentEntry, Audience, BackendEntry, EntryKind, IMAGE_DIGEST_SELECTOR_PREFIX, PAYLOAD_TYPE,
    Registry, RegistryError, RegistryFile, RemoteSaasMcpEntry, ReviewPolicy, ReviewRenewalError,
    ReviewRenewalPayload, ReviewStatus, SourceLabels, SpireRegistrationError, ToolEntry,
    ValidationError, sign_registry, validate, verify_review_renewal,
};
use tatarus_trust::{
    Role, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard, sign_statement,
};
use tempfile::TempDir;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn domain() -> TrustDomain {
    TrustDomain::parse("eval.example").unwrap()
}

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://eval.example/ns/{ns}/sa/{sa}")).unwrap()
}

fn person(id: &str) -> PersonId {
    PersonId::parse(id).unwrap()
}

fn digest(b: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([b; 32])
}

fn pinned_tool(name: &str, scope: &str, effect: Effect, zone: DataZone) -> ToolEntry {
    let json = format!(
        r#"{{"name":"{name}","description":"pinned tool","inputSchema":{{"type":"object","properties":{{}}}}}}"#
    );
    let definition: Value = parse_as(json.as_bytes(), &Limits::DEFAULT).unwrap();
    let pin: Pin = pin_tool_definition(&definition).unwrap();
    ToolEntry::new(
        ToolName::parse(name).unwrap(),
        definition,
        pin,
        ScopeName::parse(scope).unwrap(),
    )
    .with_action_classes(vec![ActionClass::InternalRecord])
    .with_effect(effect)
    .with_source_labels(SourceLabels::default())
    .with_output_zone(zone)
    .with_idempotent(matches!(effect, Effect::ReadOnly))
}

struct Reviewers {
    roots: TrustRoots,
    alice: SigningKey,
    bob: SigningKey,
    carol: SigningKey,
}

impl Reviewers {
    fn new() -> Self {
        let root = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let alice = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let bob = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let carol = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let expires = NOW.plus(DAY.saturating_mul(365));
        let doc = TrustRootsDocument::new(
            domain(),
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Issuer,
                key: root.public_key(),
                not_before: NOW.minus(DAY),
                not_after: expires,
            }],
            vec![
                TrustSigner {
                    subject: person("person:alice"),
                    key: alice.public_key(),
                    roles: [Role::RegistryReviewer].into(),
                    not_after: expires,
                },
                TrustSigner {
                    subject: person("person:bob"),
                    key: bob.public_key(),
                    roles: [Role::RegistryReviewer].into(),
                    not_after: expires,
                },
                TrustSigner {
                    subject: person("person:carol"),
                    key: carol.public_key(),
                    roles: [Role::RegistryReviewer].into(),
                    not_after: expires,
                },
            ],
        )
        .to_canonical_bytes()
        .unwrap();
        let roots = TrustRoots::load(&doc, &sha256(&doc)).unwrap();
        Self {
            roots,
            alice,
            bob,
            carol,
        }
    }

    fn load(&self, file: &RegistryFile) -> Result<Registry, RegistryError> {
        let env = sign_registry(file, &[&self.alice, &self.bob]).unwrap();
        let bytes = canonical_bytes_of(&env).unwrap();
        let dir = TempDir::new().unwrap();
        let guard = VersionGuard::open(&dir.path().join("ver.json")).unwrap();
        Registry::load(&bytes, &self.roots, &guard, NOW)
    }
}

fn valid_remote_entry() -> RemoteSaasMcpEntry {
    let mut entry = RemoteSaasMcpEntry::new(
        BackendName::parse("saas-crm").unwrap(),
        Namespace::parse("sales").unwrap(),
        "https://mcp.saas-crm.example",
        ResourceUri::parse("https://mcp.saas-crm.example/v1").unwrap(),
    )
    .with_pinned_tls_spki_sha256(digest(0xAA))
    .with_trust_tier(TrustTier::new(2).unwrap())
    .with_review(ReviewPolicy::new(
        person("person:alice"),
        NOW.plus(DAY.saturating_mul(60)),
    ));
    entry.tools.push(pinned_tool(
        "crm.search",
        "crm:read",
        Effect::ReadOnly,
        DataZone::Zone3,
    ));
    entry
}

#[test]
fn remote_saas_mcp_admits_valid_entry_and_enforces_tier_zone_taint_and_pin_invariants() {
    let reviewers = Reviewers::new();
    let file = RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(valid_remote_entry());
    let registry = reviewers.load(&file).unwrap();

    assert_eq!(registry.remote_saas_mcp().len(), 1);
    let remote = registry
        .remote_saas_mcp_by_name(&BackendName::parse("saas-crm").unwrap())
        .expect("remote entry indexed");
    assert_eq!(remote.trust_tier(), TrustTier::new(2).unwrap());
    assert!(remote.starts_tainted());
    assert!(!remote.has_workload_identity());
    let tool = registry
        .remote_tool(
            &BackendName::parse("saas-crm").unwrap(),
            &ToolName::parse("crm.search").unwrap(),
        )
        .expect("remote tool indexed");
    assert_eq!(remote.effective_output_zone(tool), DataZone::Zone3);
    assert!(matches!(
        registry.entry_by_resource(&ResourceUri::parse("https://mcp.saas-crm.example/v1").unwrap()),
        Some(Audience::RemoteSaasMcp(r)) if r.name.as_str() == "saas-crm"
    ));

    // OAuth-issuer-only pin (without TLS SPKI) is also accepted per SUP-046.
    let mut oauth_only = RemoteSaasMcpEntry::new(
        BackendName::parse("saas-docs").unwrap(),
        Namespace::parse("sales").unwrap(),
        "https://mcp.saas-docs.example:8443",
        ResourceUri::parse("https://mcp.saas-docs.example:8443").unwrap(),
    )
    .with_pinned_oauth_issuer(ResourceUri::parse("https://auth.saas-docs.example/oauth2").unwrap())
    .with_trust_tier(TrustTier::new(3).unwrap());
    oauth_only.tools.push(pinned_tool(
        "docs.get",
        "docs:read",
        Effect::ReadOnly,
        DataZone::Zone3,
    ));
    assert!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(oauth_only)).is_ok()
    );

    // 1. Missing both TLS SPKI pin and OAuth issuer -> refused (SUP-046).
    let mut no_pins = valid_remote_entry();
    no_pins.pinned_tls_spki_sha256 = None;
    no_pins.pinned_oauth_issuer = None;
    assert!(matches!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(no_pins)),
        Err(ValidationError::RemotePinMissing { .. })
    ));

    // 2. Bad origins (HTTP, IPv4, hex IP, path, userinfo) -> refused (SUP-046).
    for bad_origin in [
        "http://mcp.saas-crm.example",
        "https://169.254.169.254",
        "https://0xa9fea9fe",
        "https://mcp.saas-crm.example/path",
        "https://user@mcp.saas-crm.example",
    ] {
        let mut bad = valid_remote_entry();
        bad.origin = bad_origin.to_owned();
        assert!(
            matches!(
                validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(bad)),
                Err(ValidationError::RemoteOriginInvalid { .. })
            ),
            "origin {bad_origin} must be refused"
        );
    }

    // 3. Prefix-confusion resource URI (origin = https://mcp.saas-crm.example,
    //    resource = https://mcp.saas-crm.example.evil.test/v1) -> refused.
    let mut prefix_attack = valid_remote_entry();
    prefix_attack.resource =
        ResourceUri::parse("https://mcp.saas-crm.example.evil.test/v1").unwrap();
    assert!(matches!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(prefix_attack)),
        Err(ValidationError::RemoteResourceOriginMismatch { .. })
    ));

    // 4. Tier 0 or Tier 1 grant -> refused even with two valid reviewers (SUP-050),
    //    and direct Engine reading fails closed to Tier 3.
    for forbidden_tier in [0_u8, 1_u8] {
        let bad_tier =
            valid_remote_entry().with_trust_tier(TrustTier::new(forbidden_tier).unwrap());
        assert_eq!(
            bad_tier.trust_tier(),
            TrustTier::UNTRUSTED,
            "direct read of forbidden tier {forbidden_tier} must fail closed to Tier 3"
        );
        let file = RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(bad_tier);
        assert!(matches!(
            reviewers.load(&file),
            Err(RegistryError::Invalid(
                ValidationError::RemoteTrustTierTooHigh { tier, .. }
            )) if tier == forbidden_tier
        ));
    }

    // 5. Zone 1 or Zone 2 output grant -> refused (SUP-051).
    for bad_zone in [DataZone::Zone1, DataZone::Zone2] {
        let mut bad_z = valid_remote_entry();
        bad_z.tools = vec![pinned_tool(
            "crm.search",
            "crm:read",
            Effect::ReadOnly,
            bad_zone,
        )];
        assert!(matches!(
            validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(bad_z)),
            Err(ValidationError::RemoteOutputZoneNotZone3 { .. })
        ));
    }

    // 6. Single-reviewer signature refused (SUP-046, RMP-051).
    let single_env = sign_registry(&file, &[&reviewers.alice]).unwrap();
    let single_bytes = canonical_bytes_of(&single_env).unwrap();
    let dir = TempDir::new().unwrap();
    let guard = VersionGuard::open(&dir.path().join("ver.json")).unwrap();
    assert!(matches!(
        Registry::load(&single_bytes, &reviewers.roots, &guard, NOW),
        Err(RegistryError::Statement(_))
    ));

    // 7. Third-party remote_saas_mcp fails closed on spends_a_hop.
    assert!(
        registry.spends_a_hop(&ResourceUri::parse("https://mcp.saas-crm.example/v1").unwrap()),
        "remote_saas_mcp must spend a delegation hop (fail closed)"
    );

    // 8. remote_saas_mcp tools enforce the same helper_rules as internal backends.
    let mut self_helper = valid_remote_entry();
    self_helper.tools[0].preview_tool = Some(ToolName::parse("crm.search").unwrap());
    assert!(matches!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(self_helper)),
        Err(ValidationError::HelperToolIsSelf { .. })
    ));

    let mut missing_helper = valid_remote_entry();
    missing_helper.tools[0].status_tool = Some(ToolName::parse("crm.nonexistent").unwrap());
    assert!(matches!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(missing_helper)),
        Err(ValidationError::HelperToolMissing { .. })
    ));

    let mut mutating_helper = valid_remote_entry();
    mutating_helper.tools.push(pinned_tool(
        "crm.delete",
        "crm:delete",
        Effect::Destructive,
        DataZone::Zone3,
    ));
    mutating_helper.tools[0].preview_tool = Some(ToolName::parse("crm.delete").unwrap());
    assert!(matches!(
        validate(&RegistryFile::new(1, domain(), NOW).with_remote_saas_mcp(mutating_helper)),
        Err(ValidationError::HelperToolNotReadOnly { .. })
    ));
}

#[test]
fn spire_registrations_carry_oci_image_digest_exclude_remote_and_block_lapsed_deployments() {
    let reviewers = Reviewers::new();
    let review_due = NOW.plus(DAY.saturating_mul(10));
    let agent_digest = digest(0x11);
    let backend_digest = digest(0x22);

    let agent = AgentEntry::new(
        BackendName::parse("planner").unwrap(),
        spiffe("finance", "planner"),
        ResourceUri::parse("https://agents.eval.example/planner").unwrap(),
        person("person:alice"),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_image_digest(agent_digest)
    .with_review(ReviewPolicy::new(person("person:alice"), review_due));

    let mut backend = BackendEntry::new(
        BackendName::parse("ledger").unwrap(),
        Namespace::parse("finance").unwrap(),
        spiffe("finance", "ledger"),
        "ledger.finance.svc.cluster.local:8443",
        ResourceUri::parse("https://mcp.eval.example/ledger").unwrap(),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_agentic(false)
    .with_image_digest(backend_digest)
    .with_review(ReviewPolicy::new(person("person:alice"), review_due));
    backend.tools.push(pinned_tool(
        "ledger.read",
        "ledger:read",
        Effect::ReadOnly,
        DataZone::Zone2,
    ));

    let file = RegistryFile::new(1, domain(), NOW)
        .with_agent(agent)
        .with_backend(backend)
        .with_remote_saas_mcp(valid_remote_entry());
    let registry = reviewers.load(&file).unwrap();

    // Only workload entries emit SPIRE registrations; remote_saas_mcp is excluded (SUP-047/048).
    let regs = registry.spire_registrations().unwrap();
    assert_eq!(regs.len(), 2);
    assert_eq!(regs[0].entry_kind, EntryKind::Agent);
    assert_eq!(regs[0].image_digest, agent_digest);
    assert!(regs[0].selectors.contains(&format!(
        "{IMAGE_DIGEST_SELECTOR_PREFIX}{}",
        agent_digest.to_prefixed()
    )));
    assert!(regs[0].selectors.contains(&"k8s:ns:finance".to_owned()));
    assert_eq!(regs[1].entry_kind, EntryKind::Backend);
    assert_eq!(regs[1].image_digest, backend_digest);
    assert!(regs[1].selectors.contains(&format!(
        "{IMAGE_DIGEST_SELECTOR_PREFIX}{}",
        backend_digest.to_prefixed()
    )));

    // MED-023: deployment/upgrade allowed 1 day before review date, blocked on review date.
    let one_day_before = review_due.minus(DAY);
    assert!(
        registry
            .spire_registration_for(&spiffe("finance", "planner"), one_day_before)
            .is_ok()
    );
    assert!(matches!(
        registry.spire_registration_for(&spiffe("finance", "planner"), review_due),
        Err(SpireRegistrationError::DeploymentBlockedByReview {
            kind: EntryKind::Agent,
            ..
        })
    ));

    // Missing image digest fails closed (SUP-047).
    let no_digest_agent = AgentEntry::new(
        BackendName::parse("unsigned-agent").unwrap(),
        spiffe("finance", "unsigned-agent"),
        ResourceUri::parse("https://agents.eval.example/unsigned-agent").unwrap(),
        person("person:alice"),
    );
    let reg_missing = reviewers
        .load(&RegistryFile::new(1, domain(), NOW).with_agent(no_digest_agent))
        .unwrap();
    assert!(matches!(
        reg_missing.spire_registrations(),
        Err(SpireRegistrationError::MissingImageDigest {
            kind: EntryKind::Agent,
            ..
        })
    ));
}

#[test]
fn gradual_review_expiry_alerts_stages_immediate_quarantine_and_two_person_owner_renewal() {
    let reviewers = Reviewers::new();
    let due = NOW.plus(DAY.saturating_mul(40));
    let policy = ReviewPolicy::new(person("person:alice"), due);
    let tier1 = TrustTier::new(1).unwrap();
    let tier2 = TrustTier::new(2).unwrap();
    let tier3 = TrustTier::new(3).unwrap();

    // MED-022: alerts at 30, 14, 7 and 1 days before review_due_at.
    assert!(
        policy
            .alerts_due(due.minus(DAY.saturating_mul(31)))
            .is_empty()
    );
    let at_30 = policy.alerts_due(due.minus(DAY.saturating_mul(30)));
    assert_eq!(at_30.len(), 1);
    assert_eq!(at_30[0].days_before, 30);
    assert_eq!(at_30[0].owner, person("person:alice"));
    assert_eq!(
        policy.alerts_due(due.minus(DAY.saturating_mul(14))).len(),
        2
    );
    assert_eq!(policy.alerts_due(due.minus(DAY.saturating_mul(7))).len(), 3);
    assert_eq!(policy.alerts_due(due.minus(DAY)).len(), 4);

    // MED-021 / MED-023: 1 second past review date on Tier 1/2 -> DeploymentsBlocked, NOT quarantined.
    let one_sec_past = due.plus(Duration::from_secs(1));
    let s1 = policy.evaluate(tier1, one_sec_past);
    assert_eq!(s1, ReviewStatus::DeploymentsBlocked);
    assert!(!s1.deployments_allowed());
    assert!(!s1.tools_hidden());
    assert!(!s1.tool_requires_approval(Effect::ReadOnly));
    assert!(!s1.tool_requires_approval(Effect::Additive));

    // MED-024: at +6 days additive is still allowed without expiry approval; at +7 days
    // additive and destructive require approval while read-only remains unaffected.
    let six_days_past = due.plus(DAY.saturating_mul(6));
    assert_eq!(
        policy.evaluate(tier1, six_days_past),
        ReviewStatus::DeploymentsBlocked
    );
    assert!(
        !policy
            .evaluate(tier1, six_days_past)
            .tool_requires_approval(Effect::Additive)
    );

    let seven_days_past = due.plus(DAY.saturating_mul(7));
    let s7 = policy.evaluate(tier1, seven_days_past);
    assert_eq!(s7, ReviewStatus::ApprovalRequiredForWrites);
    assert!(!s7.deployments_allowed());
    assert!(!s7.tools_hidden());
    assert!(!s7.tool_requires_approval(Effect::ReadOnly));
    assert!(s7.tool_requires_approval(Effect::Additive));
    assert!(s7.tool_requires_approval(Effect::Destructive));

    // MED-026: temporary exception quarantined immediately 1 second past review date.
    let temp = policy.clone().as_temporary_exception();
    let s_temp = temp.evaluate(tier1, one_sec_past);
    assert_eq!(s_temp, ReviewStatus::Quarantined);
    assert!(s_temp.tools_hidden());
    assert!(!s_temp.deployments_allowed());

    // MED-027: Trust Tier 3 quarantined immediately, while Trust Tier 2 stays non-quarantined.
    assert_eq!(
        policy.evaluate(tier3, one_sec_past),
        ReviewStatus::Quarantined
    );
    assert_eq!(
        policy.evaluate(tier2, one_sec_past),
        ReviewStatus::DeploymentsBlocked
    );

    // MED-025: renewal requires owner + one other distinct person.
    let entry_name = BackendName::parse("planner").unwrap();
    let renewal = ReviewRenewalPayload {
        entry_name: entry_name.clone(),
        owner: person("person:alice"),
        previous_review_due_at: due,
        new_review_due_at: due.plus(DAY.saturating_mul(90)),
    };
    let renewal_bytes = canonical_bytes_of(&renewal).unwrap();

    // Owner alone -> refused.
    let owner_only = sign_statement(PAYLOAD_TYPE, &renewal_bytes, &[&reviewers.alice]).unwrap();
    assert!(matches!(
        verify_review_renewal(
            &entry_name,
            &policy,
            &owner_only,
            &reviewers.roots,
            one_sec_past
        ),
        Err(ReviewRenewalError::Statement(_))
    ));

    // Two people neither of whom is owner (bob + carol) -> refused.
    let non_owners = sign_statement(
        PAYLOAD_TYPE,
        &renewal_bytes,
        &[&reviewers.bob, &reviewers.carol],
    )
    .unwrap();
    assert!(matches!(
        verify_review_renewal(
            &entry_name,
            &policy,
            &non_owners,
            &reviewers.roots,
            one_sec_past
        ),
        Err(ReviewRenewalError::OwnerSignatureMissing)
    ));

    // Owner + non-advancing date -> refused.
    let stale_renewal = ReviewRenewalPayload {
        new_review_due_at: due,
        ..renewal.clone()
    };
    let stale_env = sign_statement(
        PAYLOAD_TYPE,
        &canonical_bytes_of(&stale_renewal).unwrap(),
        &[&reviewers.alice, &reviewers.bob],
    )
    .unwrap();
    assert!(matches!(
        verify_review_renewal(
            &entry_name,
            &policy,
            &stale_env,
            &reviewers.roots,
            one_sec_past
        ),
        Err(ReviewRenewalError::NonAdvancingDate)
    ));

    // Owner (alice) + second person (bob) with advancing date -> accepted!
    let valid_env = sign_statement(
        PAYLOAD_TYPE,
        &renewal_bytes,
        &[&reviewers.alice, &reviewers.bob],
    )
    .unwrap();
    let updated = verify_review_renewal(
        &entry_name,
        &policy,
        &valid_env,
        &reviewers.roots,
        one_sec_past,
    )
    .unwrap();
    assert_eq!(updated.review_due_at, renewal.new_review_due_at);
    assert_eq!(
        updated.evaluate(tier1, one_sec_past),
        ReviewStatus::Approved
    );
}
