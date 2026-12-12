//! Replay the recorded inventory and scanner contracts at the verification boundaries.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyId, Namespace, ScopeName, SpiffeId, TrustDomain, TrustTier, UnixMillis};
use tatarus_crypto::{PublicKey, SignatureAlgorithm, SigningKey, dsse, sha256};
use tatarus_governance::discovery::{
    self, Discovery, Finding, Mode, Report, ReviewReason, ScannerPin, Snapshot,
};
use tatarus_governance::{EvidenceError, SigningPin, inventory, provenance};

const NATIVE: &[u8] = include_bytes!("../../../tests/fixtures/contracts/symbiote-agentbom.json");
const ENVELOPE: &[u8] =
    include_bytes!("../../../tests/fixtures/contracts/symbiote-agentbom.dsse.json");
const PROJECTION: &[u8] =
    include_bytes!("../../../tests/fixtures/contracts/symbiote-cyclonedx.json");
const PROJECTION_ENVELOPE: &[u8] =
    include_bytes!("../../../tests/fixtures/contracts/symbiote-cyclonedx.dsse.json");
const FIXTURE_PUBLIC_KEY: &str =
    include_str!("../../../tests/fixtures/contracts/symbiote-fixture.pub.pem");
const SCANS: &str =
    include_str!("../../../tests/fixtures/contracts/shadowscan/findings-contract-suite.json");
const NOW: UnixMillis = UnixMillis::from_secs(1_796_000_000);
const FIXTURE_NOW: UnixMillis = UnixMillis::from_secs(1_796_309_400);
const REVISION: &str = "00112233445566778899aabbccddeeff00112233";

fn namespace() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn workload(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.corp/ns/finance/sa/{name}")).unwrap()
}

fn pin(key_id: KeyId, key: PublicKey) -> SigningPin {
    SigningPin {
        key_id,
        key,
        valid_from: UnixMillis::EPOCH,
        valid_until: NOW.plus(Duration::from_secs(10_000)),
    }
}

fn native_pin(signer: SigningPin) -> inventory::InventoryPin {
    inventory::InventoryPin {
        tenant: namespace(),
        trust_domain: TrustDomain::parse("prod.corp").unwrap(),
        signer,
        max_age: Duration::from_secs(600),
        reviewed_revision: None,
    }
}

fn envelope<T: serde::Serialize>(kind: &str, body: &T, key: &SigningKey) -> Vec<u8> {
    let canonical = canonical_bytes_of(body).unwrap();
    let envelope = dsse::sign(kind, &canonical, &[key]).unwrap();
    canonical_bytes_of(&envelope).unwrap()
}

#[test]
fn captured_native_bom_compiles_without_granting_workload_authority() {
    let der = FIXTURE_PUBLIC_KEY.lines().nth(1).unwrap();
    let der = tatarus_crypto::b64_decode_strict(der).unwrap();
    let key = PublicKey::from_spki_der(&der).unwrap();
    let kid =
        KeyId::parse("6054c0c2cece66490337e49b552e06b8ca49853d8d32aeb3ce86328d4bbb9eaf").unwrap();
    let mut pin = native_pin(pin(kid, key));
    pin.signer.valid_until = FIXTURE_NOW.plus(Duration::from_secs(600));
    let inventory = inventory::compile(
        NATIVE,
        ENVELOPE,
        "symbiote-agentbom.json",
        &namespace(),
        &pin,
        FIXTURE_NOW,
    )
    .unwrap();
    assert_eq!(inventory.digest(), sha256(NATIVE));
    assert_eq!(inventory.components().len(), 3);
    assert_eq!(
        inventory.check_workload(&workload("agent"), sha256(b"fixture image"), FIXTURE_NOW),
        Err(EvidenceError::Subject)
    );

    for native in [&[NATIVE, b"\n"].concat()[..], PROJECTION] {
        assert_eq!(
            inventory::compile(
                native,
                ENVELOPE,
                "symbiote-agentbom.json",
                &namespace(),
                &pin,
                FIXTURE_NOW
            )
            .unwrap_err(),
            EvidenceError::Subject
        );
    }
    assert_eq!(
        inventory::compile(
            PROJECTION,
            PROJECTION_ENVELOPE,
            "symbiote-cyclonedx.json",
            &namespace(),
            &pin,
            FIXTURE_NOW
        )
        .unwrap_err(),
        EvidenceError::Format
    );
    let other_tenant = Namespace::parse("research").unwrap();
    assert_eq!(
        inventory::compile(
            NATIVE,
            ENVELOPE,
            "symbiote-agentbom.json",
            &other_tenant,
            &pin,
            FIXTURE_NOW
        )
        .unwrap_err(),
        EvidenceError::Scope
    );
    assert_eq!(
        inventory::compile(
            NATIVE,
            ENVELOPE,
            "symbiote-agentbom.json",
            &namespace(),
            &pin,
            pin.signer.valid_until
        )
        .unwrap_err(),
        EvidenceError::Scope
    );
}

#[test]
fn compiled_workloads_bind_the_exact_identity_and_image() {
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut trust = native_pin(pin(signer.key_id(), signer.public_key()));
    trust.reviewed_revision = Some(REVISION.to_owned());
    let image = sha256(b"image release");
    let agent = workload("service");
    let document = json!({
        "metadata": { "spec_version": "1.1.0" },
        "components": [{ "bom_ref": "workload:service", "component_type": "agent", "trust_tier": 0,
            "properties": { "tatarusgate.workload_spiffe_id": agent, "tatarusgate.image_digest": image.to_prefixed() } }],
        "dependencies": []
    });
    let bytes = canonical_bytes_of(&document).unwrap();
    let mut signed_statement = json!({
        "_type": "https://in-toto.io/Statement/v1", "predicateType": "https://github.com/Hunzee-VC/Nexus-Symbiote/attestation/inventory/v1",
        "subject": [{ "name": "inventory.json", "digest": { "sha256": sha256(&bytes).to_hex() } }],
        "predicate": { "version": "1", "purpose": "reviewed", "signed_at": NOW.to_rfc3339(),
            "subject_format": "nexus-symbiote-aibom", "spec_version": "1.1.0",
            "content_profile": "nexus-symbiote/inventory-content/v1", "content_digest": sha256(&bytes).to_prefixed(),
            "source_revision": REVISION }
    });
    let signature = envelope(inventory::PAYLOAD_TYPE, &signed_statement, &signer);
    let compiled = inventory::compile(
        &bytes,
        &signature,
        "inventory.json",
        &namespace(),
        &trust,
        NOW,
    )
    .unwrap();
    assert_eq!(compiled.check_workload(&agent, image, NOW), Ok(()));
    assert_eq!(
        compiled.check_workload(&workload("other-service"), image, NOW),
        Err(EvidenceError::Subject)
    );
    assert_eq!(
        compiled.check_workload(&agent, sha256(b"different image"), NOW),
        Err(EvidenceError::Subject)
    );
    assert!(
        !serde_json::to_string(&compiled)
            .unwrap()
            .contains("trust_tier")
    );

    verify_provenance(&compiled, &agent, image, &trust, &bytes, &signature);
    assert_eq!(
        compiled.check_workload(&agent, image, NOW.plus(trust.max_age)),
        Err(EvidenceError::Scope)
    );
    let compile_statement = |statement: &Value, pin: &inventory::InventoryPin| {
        let signed = envelope(inventory::PAYLOAD_TYPE, statement, &signer);
        inventory::compile(&bytes, &signed, "inventory.json", &namespace(), pin, NOW)
    };
    for (timestamp, expected) in [
        ("invalid".to_owned(), EvidenceError::Format),
        (
            NOW.minus(Duration::from_secs(601)).to_rfc3339(),
            EvidenceError::Scope,
        ),
        (
            NOW.plus(Duration::from_secs(301)).to_rfc3339(),
            EvidenceError::Scope,
        ),
    ] {
        let mut altered = signed_statement.clone();
        *altered.pointer_mut("/predicate/signed_at").unwrap() = json!(timestamp);
        assert_eq!(compile_statement(&altered, &trust).unwrap_err(), expected);
    }
    for claimed in [
        Value::Null,
        json!("11112233445566778899aabbccddeeff00112233"),
    ] {
        let mut altered = signed_statement.clone();
        *altered.pointer_mut("/predicate/source_revision").unwrap() = claimed;
        assert_eq!(
            compile_statement(&altered, &trust).unwrap_err(),
            EvidenceError::Subject
        );
    }
    let audit_pin = native_pin(trust.signer.clone());
    let audit_only = compile_statement(&signed_statement, &audit_pin).unwrap();
    assert_eq!(
        audit_only.check_workload(&agent, image, NOW),
        Err(EvidenceError::Subject)
    );

    signed_statement["predicate"]["purpose"] = json!("generated");
    let generated = envelope(inventory::PAYLOAD_TYPE, &signed_statement, &signer);
    let inventory_only = inventory::compile(
        &bytes,
        &generated,
        "inventory.json",
        &namespace(),
        &trust,
        NOW,
    )
    .unwrap();
    assert_eq!(
        inventory_only.check_workload(&agent, image, NOW),
        Err(EvidenceError::Subject)
    );

    let foreign_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let foreign_signature = envelope(inventory::PAYLOAD_TYPE, &signed_statement, &foreign_signer);
    assert_eq!(
        inventory::compile(
            &bytes,
            &foreign_signature,
            "inventory.json",
            &namespace(),
            &trust,
            NOW
        )
        .unwrap_err(),
        EvidenceError::Signature
    );
}

fn check_controller_review(
    binding: &tatarus_governance::review::Binding<'_>,
    native: &[u8],
    signature: &[u8],
    good: &[u8],
    unpinned: &[u8],
) {
    let reviewer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut altered = native.to_vec();
    *altered.last_mut().unwrap() = b' ';
    for (document, proof, build, result) in [
        (native, signature, good, "verified"),
        (native, &[][..], good, "inventory_refused"),
        (&altered[..], signature, good, "inventory_refused"),
        (native, signature, unpinned, "builder_refused"),
        (native, &[][..], unpinned, "builder_refused"),
    ] {
        let bytes = binding
            .review(document, proof, build, NOW, &reviewer)
            .unwrap();
        let envelope: dsse::Envelope = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            envelope.payload_type,
            tatarus_governance::review::REVIEW_TYPE
        );
        let verified = dsse::verify(
            &envelope,
            &|kid| (kid == &reviewer.key_id()).then(|| reviewer.public_key()),
            4096,
        )
        .unwrap();
        let payload: Value = serde_json::from_slice(verified.payload()).unwrap();
        assert_eq!(
            payload,
            json!({
                "registry":binding.registry.to_hex(),
                "backend":"books",
                "namespace":namespace().as_str(),
                "issued_at":NOW.to_rfc3339(),
                "expires_at":NOW.plus(Duration::from_secs(60)).to_rfc3339(),
                "result":result,
            })
        );
    }
}

fn verify_provenance(
    compiled: &inventory::VerifiedInventory,
    agent: &SpiffeId,
    image: tatarus_core::Sha256Digest,
    trust: &inventory::InventoryPin,
    native: &[u8],
    inventory_signature: &[u8],
) {
    let builder = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let builder_pin = provenance::BuilderPin {
        tenant: namespace(),
        signer: pin(builder.key_id(), builder.public_key()),
        builder_id: "https://example.org/ci/workload-builder".to_owned(),
        build_type: "https://example.org/ci/container/v1".to_owned(),
        source: "git+https://example.org/finance/agent@refs/tags/v1".to_owned(),
        revision: REVISION.to_owned(),
        source_material: "git+https://example.org/finance/agent@refs/tags/v1".to_owned(),
        certified_level: provenance::BuildLevel::Two,
    };
    let image_name = "registry.example.org/finance/agent";
    let candidate = provenance::Candidate {
        identity: agent,
        image_name,
        image_digest: image,
        minimum_level: provenance::BuildLevel::Two,
    };
    let mut statement = json!({
        "_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://slsa.dev/provenance/v0.2",
        "subject": [{ "name": image_name, "digest": { "sha256": image.to_hex() } }],
        "predicate": { "buildType": builder_pin.build_type, "builder": { "id": builder_pin.builder_id },
            "invocation": { "configSource": { "uri": builder_pin.source, "digest": { "sha1": builder_pin.revision } } },
            "materials": [{ "uri": builder_pin.source_material, "digest": { "sha1": builder_pin.revision } }] }
    });
    let signed = envelope(inventory::PAYLOAD_TYPE, &statement, &builder);
    let allowed =
        provenance::authorize_image(compiled, &candidate, &signed, &builder_pin, NOW).unwrap();
    assert_eq!(allowed.identity(), agent);
    assert_eq!(allowed.image_digest(), image);
    assert_eq!(allowed.inventory_digest(), compiled.digest());

    let mut unpinned = statement.clone();
    *unpinned.pointer_mut("/predicate/builder/id").unwrap() = json!("other-builder");
    let unpinned = envelope(inventory::PAYLOAD_TYPE, &unpinned, &builder);
    check_controller_review(
        &tatarus_governance::review::Binding {
            registry: sha256(b"reviewed snapshot"),
            backend: &tatarus_core::BackendName::parse("books").unwrap(),
            candidate: &candidate,
            builder: &builder_pin,
            filename: "inventory.json",
            inventory: trust,
        },
        native,
        inventory_signature,
        &signed,
        &unpinned,
    );

    let require_hardened = provenance::Candidate {
        minimum_level: provenance::BuildLevel::Three,
        ..candidate
    };
    assert_eq!(
        provenance::authorize_image(compiled, &require_hardened, &signed, &builder_pin, NOW),
        Err(EvidenceError::Scope)
    );
    for replacement in [
        json!([]),
        json!([{ "uri": "git+https://example.org/other/agent", "digest": { "sha1": REVISION } }]),
        json!([{ "uri": builder_pin.source_material, "digest": { "sha1": "11112233445566778899aabbccddeeff00112233" } }]),
        json!([
            { "uri": builder_pin.source_material, "digest": { "sha1": REVISION } },
            { "uri": builder_pin.source_material, "digest": { "sha1": "11112233445566778899aabbccddeeff00112233" } }
        ]),
    ] {
        let mut altered = statement.clone();
        *altered.pointer_mut("/predicate/materials").unwrap() = replacement;
        let signed = envelope(inventory::PAYLOAD_TYPE, &altered, &builder);
        assert_eq!(
            provenance::authorize_image(compiled, &candidate, &signed, &builder_pin, NOW),
            Err(EvidenceError::Subject)
        );
    }
    *statement
        .pointer_mut("/predicate/invocation/configSource/uri")
        .unwrap() = json!("git+https://example.org/other/agent@refs/tags/v1");
    let wrong_source = envelope(inventory::PAYLOAD_TYPE, &statement, &builder);
    assert_eq!(
        provenance::authorize_image(compiled, &candidate, &wrong_source, &builder_pin, NOW),
        Err(EvidenceError::Subject)
    );
}

fn scanner() -> (ScannerPin, SigningKey) {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    (
        ScannerPin {
            identity: workload("scanner"),
            scope: ScopeName::parse("cluster:us-east-1").unwrap(),
            signer: pin(key.key_id(), key.public_key()),
        },
        key,
    )
}

#[derive(Deserialize)]
struct Cases {
    cases: Vec<ScanCase>,
}

#[derive(Deserialize)]
struct ScanCase {
    name: String,
    expect_holds: usize,
    expect_frozen: bool,
    report: Value,
}

#[test]
fn signed_shadow_scan_contract_uses_the_controller_mesh_as_its_authority() {
    let (pin, key) = scanner();
    let cases: Cases = serde_json::from_str(SCANS).unwrap();
    let tenant = namespace();
    let approved = BTreeMap::new();
    let platform = BTreeSet::new();
    let mesh = BTreeSet::from([
        workload("shadow-bot"),
        workload("shadow-bot-2"),
        workload("unknown"),
    ]);
    let snapshot = Snapshot {
        tenant: &tenant,
        scope: &pin.scope,
        generation: 2,
        mesh_sampled_at: NOW,
        approved: &approved,
        platform: &platform,
        mesh: &mesh,
        backend_count: 100,
    };
    for case in cases.cases {
        let mut report = case.report;
        report["sequence"] = json!(1);
        report["issued_at"] = json!(NOW);
        let mut state = Discovery::new(&pin);
        let signed = envelope(discovery::PAYLOAD_TYPE, &report, &key);
        let verified = discovery::verify(&signed, &pin.identity, &pin, NOW).unwrap();
        let outcome = state
            .apply(verified, &snapshot, Mode::Enforce, NOW)
            .unwrap();
        assert_eq!(outcome.holds.len(), case.expect_holds, "{}", case.name);
        assert_eq!(
            outcome.freeze_promotions, case.expect_frozen,
            "{}",
            case.name
        );
    }
}

fn finding(index: usize) -> Finding {
    Finding {
        finding_id: ScopeName::parse(&format!("finding-{index}")).unwrap(),
        in_inventory: false,
        inside_mesh: true,
        classified: true,
        mesh_attested_id: workload(&format!("candidate-{index}")).as_str().to_owned(),
        description: "synthetic reconciliation observation".to_owned(),
    }
}

#[test]
fn governance_rounds_the_hourly_hold_budget_down() {
    let (pin, key) = scanner();
    let report = Report {
        tenant: namespace(),
        scope: pin.scope.clone(),
        inventory_generation: 2,
        sequence: 1,
        issued_at: NOW,
        exit_code: 2,
        findings: vec![finding(1), finding(2)],
    };
    let signed = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    let mesh = BTreeSet::from([workload("candidate-1"), workload("candidate-2")]);
    for (backend_count, expected) in [(19, 0), (20, 1), (21, 1), (40, 2)] {
        let snapshot = Snapshot {
            tenant: &report.tenant,
            scope: &pin.scope,
            generation: report.inventory_generation,
            mesh_sampled_at: NOW,
            approved: &BTreeMap::new(),
            platform: &BTreeSet::new(),
            mesh: &mesh,
            backend_count,
        };
        let verified = discovery::verify(&signed, &pin.identity, &pin, NOW).unwrap();
        let result = Discovery::new(&pin)
            .apply(verified, &snapshot, Mode::Enforce, NOW)
            .unwrap();
        assert_eq!(result.holds.len(), expected, "{backend_count} backends");
        assert_eq!(
            result.review.len(),
            report.findings.len().saturating_sub(expected)
        );
        assert!(
            result
                .review
                .values()
                .all(|why| *why == ReviewReason::Budget)
        );
    }
}

#[test]
fn dry_run_and_replay_never_create_or_extend_holds() {
    let (pin, key) = scanner();
    let candidate = workload("candidate-1");
    let tenant = namespace();
    let approved = BTreeMap::new();
    let platform = BTreeSet::new();
    let mesh = BTreeSet::from([candidate.clone()]);
    let snapshot = Snapshot {
        tenant: &tenant,
        scope: &pin.scope,
        generation: 2,
        mesh_sampled_at: NOW,
        approved: &approved,
        platform: &platform,
        mesh: &mesh,
        backend_count: 100,
    };
    let mut state = Discovery::new(&pin);
    let mut report = Report {
        tenant: tenant.clone(),
        scope: pin.scope.clone(),
        inventory_generation: 2,
        sequence: 1,
        issued_at: NOW,
        exit_code: 2,
        findings: vec![finding(1)],
    };
    let dry = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    let verified = discovery::verify(&dry, &pin.identity, &pin, NOW).unwrap();
    let result = state
        .apply(verified, &snapshot, Mode::default(), NOW)
        .unwrap();
    assert!(result.holds.is_empty());
    assert_eq!(result.review.values().next(), Some(&ReviewReason::Audit));

    report.sequence = 2;
    let signed = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    assert!(discovery::verify(&signed, &candidate, &pin, NOW).is_err());
    let verified = discovery::verify(&signed, &pin.identity, &pin, NOW).unwrap();
    let result = state
        .apply(verified, &snapshot, Mode::Enforce, NOW)
        .unwrap();
    assert_eq!(result.holds[0].identity, candidate);
    assert_eq!(
        result.holds[0].expires_at,
        NOW.plus(discovery::HOLD_LIFETIME)
    );
    let repeated = discovery::verify(&signed, &pin.identity, &pin, NOW).unwrap();
    assert_eq!(
        state
            .apply(repeated, &snapshot, Mode::Enforce, NOW)
            .unwrap_err(),
        EvidenceError::Scope
    );

    report.sequence = 3;
    let reissued = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    let verified = discovery::verify(&reissued, &pin.identity, &pin, NOW).unwrap();
    assert!(
        state
            .apply(verified, &snapshot, Mode::Enforce, NOW)
            .unwrap()
            .holds
            .is_empty()
    );
}

#[test]
fn signed_claims_cannot_hold_unattested_platform_or_over_budget_identities() {
    let (pin, key) = scanner();
    let tenant = namespace();
    let approved = BTreeMap::from([(workload("candidate-2"), TrustTier::new(1).unwrap())]);
    let platform = BTreeSet::from([workload("candidate-3")]);
    let mesh: BTreeSet<_> = (2..=10)
        .map(|n| workload(&format!("candidate-{n}")))
        .collect();
    let mut view = Snapshot {
        tenant: &tenant,
        scope: &pin.scope,
        generation: 2,
        mesh_sampled_at: NOW,
        approved: &approved,
        platform: &platform,
        mesh: &mesh,
        backend_count: 100,
    };
    let mut state = Discovery::new(&pin);
    let mut report = Report {
        tenant: tenant.clone(),
        scope: pin.scope.clone(),
        inventory_generation: 2,
        sequence: 1,
        issued_at: NOW,
        exit_code: 2,
        findings: (1..=7).map(finding).collect(),
    };
    let signed = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    let verified = discovery::verify(&signed, &pin.identity, &pin, NOW).unwrap();
    let result = state.apply(verified, &view, Mode::Enforce, NOW).unwrap();
    assert_eq!(
        result
            .holds
            .into_iter()
            .map(|hold| hold.identity)
            .collect::<Vec<_>>(),
        [
            workload("candidate-4"),
            workload("candidate-5"),
            workload("candidate-6")
        ]
    );
    assert_eq!(
        result.review.get(&finding(1).finding_id),
        Some(&ReviewReason::Evidence)
    );
    assert_eq!(
        result.review.get(&finding(2).finding_id),
        Some(&ReviewReason::RegisteredDrift)
    );
    assert_eq!(
        result.review.get(&finding(3).finding_id),
        Some(&ReviewReason::Evidence)
    );
    assert_eq!(
        result.review.get(&finding(7).finding_id),
        Some(&ReviewReason::Budget)
    );

    let later = NOW.plus(Duration::from_secs(601));
    view.mesh_sampled_at = later;
    report.issued_at = later;
    report.sequence = 2;
    report.findings = (7..=10).map(finding).collect();
    let signed = envelope(discovery::PAYLOAD_TYPE, &report, &key);
    let verified = discovery::verify(&signed, &pin.identity, &pin, later).unwrap();
    let next = state.apply(verified, &view, Mode::Enforce, later).unwrap();
    assert_eq!(next.holds.len(), 2);
    assert_eq!(
        next.review
            .values()
            .filter(|reason| **reason == ReviewReason::Budget)
            .count(),
        2
    );
}
