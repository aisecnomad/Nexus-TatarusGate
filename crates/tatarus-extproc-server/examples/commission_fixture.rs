//! Prepare signed inputs for a disposable, read-only Helm exercise.
//!
//! Static fixture values and signatures are asserted like other integration-test fixtures.
//! Operator-supplied paths, image pins and Pod observations return descriptive errors.
#![allow(clippy::unwrap_used)]
#[path = "../tests/common/mod.rs"]
mod common;
use anyhow::{Context, Result, ensure};
use common::deployment::{
    AGENT_NAME, AGENT_RESOURCE, CONNECTOR_NAME, CONNECTOR_RESOURCE, FLOOR_POLICY, READ_TOOL, ROUTE,
    SELF_SCOPE, TEAM_POLICY, scope, tool,
};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use tatarus_registry::{
    ApproverEntry, CommitAuthorization, Credential, CredentialId, UndoEvidence,
};
use zeroize::Zeroizing;

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::{
    fs, fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path, time::Duration,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Effect, KeyCustody, Namespace, PersonId, ResourceUri, RevocationCheck,
    Sha256Digest, SpiffeId, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_core::{Clock, SystemClock};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{
    AccessPolicy, KeyManager, PublicKey, RootKeyClass, SignatureAlgorithm, Signer, SigningKey,
    SoftwareKeyStore, sha256,
};
use tatarus_pap::bundle::SignPlatformRequest;
use tatarus_pap::{TeamBundleEntry, TeamInventory, generate_policy_schema, sign_platform_bundle};
use tatarus_policy::{BundleVersion, PolicySchema};
use tatarus_registry::{
    AgentEntry, BackendEntry, EdgeEntry, Grant, ImageRepository, Registry, RegistryFile,
    ReviewPolicy, RouteEntry, StateIsolation, sign_registry,
};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, SignedEntryCatalog,
    TokenService, sign_minimal_entry_catalog,
};
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, Role, TRUST_ROOTS_SCHEMA, TrustRoot,
    TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard, WorkingKeyClass,
    issue_key_certificate, issue_node_certificate,
};
use tatarus_wal::{StatementKind, WalAccess, sign_access_document};
const DOMAIN: &str = "drill.example";
fn spiffe(ns: &str, acct: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{acct}")).unwrap()
}
fn engine() -> SpiffeId {
    spiffe("gateway", "engine")
}
fn envoy_client() -> SpiffeId {
    spiffe("gateway", "envoy-client")
}
fn now() -> UnixMillis {
    SystemClock.now()
}
fn write(path: impl AsRef<Path>, data: &[u8]) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(data).unwrap();
    file.sync_all().unwrap();
}
fn agent() -> SpiffeId {
    spiffe("finance", AGENT_NAME)
}
fn connector() -> SpiffeId {
    spiffe("finance", CONNECTOR_NAME)
}
fn token_service_id() -> SpiffeId {
    spiffe("tatarus-system", "token-service")
}
fn edge() -> SpiffeId {
    spiffe("tatarus-system", "gateway-edge")
}
fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}
fn issuer() -> ResourceUri {
    ResourceUri::parse("https://tokens.dev.example").unwrap()
}
fn write_fixture() -> bool {
    std::env::var("FIXTURE_WRITE").ok().as_deref() == Some("1")
}

/// Development user that owns the labelled test root. Not a person.
const WRITE_USER: &str = "usr_7c1f3a9e5b2d4f08";
/// Sixteen raw bytes, canonical unpadded base64url.
const WRITE_CREDENTIAL: &str = "ZGV2ZWxvcG1lbnQtY3JlZA";

fn write_approver() -> ApproverEntry {
    let output = std::path::PathBuf::from(std::env::var_os("FIXTURE_OUTPUT").unwrap());
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    write(
        output.join("inputs/approver.key"),
        key.to_pkcs8().unwrap().as_slice(),
    );
    ApproverEntry {
        person: PersonId::parse("person:owner-1").unwrap(),
        user: Some(tatarus_core::UserHandle::parse(WRITE_USER).unwrap()),
        credentials: vec![Credential {
            credential_id: CredentialId::parse(WRITE_CREDENTIAL).unwrap(),
            public_key: key.public_key(),
            rp_id: "approve.example.org".to_owned(),
            enrolled_at: now(),
        }],
        revoked: false,
    }
}

fn signed_catalog(
    client_image: Sha256Digest,
    roots: &TrustRoots,
    reviewers: [&SigningKey; 2],
) -> Vec<u8> {
    let finance = Namespace::parse("finance").unwrap();
    let write = write_fixture();
    let scopes = if write {
        BTreeSet::from([scope("records:read"), scope("records:write")])
    } else {
        BTreeSet::from([scope("records:read")])
    };
    let doc = MinimalEntryCatalogDoc {
        federation: Vec::new(),
        schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
        version: 1,
        trust_domain: domain(),
        edge_initiators: BTreeSet::from([edge()]),
        // The processing server asks for each backend's credential as
        // the agent whose certificate Envoy forwarded (ADR 0006).
        forwarding_gateways: BTreeSet::from([envoy_client()]),
        agents: vec![MinimalAgentEntry {
            name: BackendName::parse(AGENT_NAME).unwrap(),
            namespace: finance.clone(),
            spiffe_id: agent(),
            resource_uri: Some(ResourceUri::parse(AGENT_RESOURCE).unwrap()),
            image_digest: client_image,
            state_isolation: Some(StateIsolation::SingleUser),
            max_hops: Some(2),
            supported_scopes: BTreeSet::from([scope(SELF_SCOPE)]),
            allowed_targets: BTreeMap::from([
                (
                    BackendName::parse(AGENT_NAME).unwrap(),
                    BTreeSet::from([scope(SELF_SCOPE)]),
                ),
                (BackendName::parse(CONNECTOR_NAME).unwrap(), scopes.clone()),
            ]),
        }],
        backends: vec![MinimalBackendEntry {
            name: BackendName::parse(CONNECTOR_NAME).unwrap(),
            namespace: finance,
            spiffe_id: connector(),
            resource_uri: ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
            agentic: Some(false),
            supported_scopes: scopes,
            cumulative_limits: std::collections::BTreeMap::new(),
            read_only_tools: BTreeMap::from([(
                tatarus_core::ToolName::parse(READ_TOOL).unwrap(),
                scope("records:read"),
            )]),
            high_impact_tools: if write {
                BTreeSet::from([tatarus_core::ToolName::parse("annotate_record").unwrap()])
            } else {
                BTreeSet::new()
            },
            destructive_scopes: BTreeSet::new(),
            external_sink: false,
        }],
    };
    let [first, second] = reviewers;
    let signers: [&dyn Signer; 2] = [first, second];
    sign_minimal_entry_catalog(&doc, roots, &signers, 2, now()).unwrap()
}

struct Fixture {
    roots: TrustRoots,
    roots_bytes: Vec<u8>,
    km: SoftwareKeyStore,
    reviewer_a: SigningKey,
    reviewer_b: SigningKey,
    admin: SigningKey,
}
impl Fixture {
    fn new(base: &Path) -> Self {
        let policy = AccessPolicy {
            issuer: token_service_id(),
            revocation: spiffe("tatarus-system", "revocation"),
            freshness: spiffe("tatarus-system", "freshness"),
            enrolment: spiffe("tatarus-system", "enrolment"),
            ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
            agent_card: spiffe("tatarus-system", "registry"),
            argument_hash: spiffe("tatarus-system", "gateway-hash"),
            session_seal: spiffe("tatarus-system", "gateway-session"),
            approval_code: spiffe("tatarus-system", "approval-verifier"),
            subject_map: token_service_id(),
        };
        let km =
            SoftwareKeyStore::create(&base.join("inputs/secrets/tokend-keystore"), policy).unwrap();
        let window = Duration::from_secs(24 * 60 * 60);
        let root_entries: Vec<TrustRoot> = RootKeyClass::ALL
            .into_iter()
            .map(|class| TrustRoot {
                class,
                key: km.root_public_key(class).unwrap(),
                not_before: now().minus(Duration::from_secs(3 * 3600)),
                not_after: now().plus(window),
            })
            .collect();
        let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let signer = |key: &SigningKey, id: &str| TrustSigner {
            subject: PersonId::parse(id).unwrap(),
            key: key.public_key(),
            // The reviewers sign the Registry and the policy bundle.
            roles: BTreeSet::from([Role::RegistryReviewer, Role::PolicySigner]),
            not_after: now().plus(window),
        };
        let admin = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let doc = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: domain(),
            custody: KeyCustody::Evaluation,
            roots: root_entries,
            signers: vec![
                signer(&reviewer_a, "person:7f3a9c01"),
                signer(&reviewer_b, "person:7f3a9c02"),
                TrustSigner {
                    subject: PersonId::parse("person:7f3a9c03").unwrap(),
                    key: admin.public_key(),
                    roles: BTreeSet::from([Role::PlatformAdmin]),
                    not_after: now().plus(window),
                },
            ],
        };
        let roots_bytes = canonical_bytes_of(&doc).unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        Self {
            roots,
            roots_bytes,
            km,
            reviewer_a,
            reviewer_b,
            admin,
        }
    }
    fn registry_file(
        address: String,
        repository: ImageRepository,
        image_digest: Sha256Digest,
    ) -> RegistryFile {
        let finance = Namespace::parse("finance").unwrap();
        let review_due_at = now().plus(Duration::from_secs(24 * 3600));
        let mut backend = BackendEntry::new(
            BackendName::parse(CONNECTOR_NAME).unwrap(),
            finance.clone(),
            connector(),
            address,
            ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_revocation_check(RevocationCheck::OrderedWithCommit)
        .with_image(repository.clone(), image_digest)
        .with_review(ReviewPolicy::new(
            PersonId::parse("person:owner-1").unwrap(),
            review_due_at,
        ));
        backend.tools = vec![tool(READ_TOOL, "records:read", Effect::ReadOnly)];
        if write_fixture() {
            // The connector serves these exact definitions. The simplified
            // fixture tool uses argument `id`, which the annotation admission
            // refuses.
            backend = backend.with_commit_authorization(CommitAuthorization {
                verifies_approval: true,
                checks_version: true,
                records_operation_and_approval: true,
                conformance_report: sha256(b"records connector conformance"),
                image_digest,
                review_due_at,
            });
            let definition = tatarus_canon::from_serde_json(
                &tatarus_connector::tools::Tool::AnnotateRecord.definition(),
            )
            .unwrap();
            let pin = tatarus_registry::pin::pin_tool_definition(&definition).unwrap();
            let mut annotation = tatarus_registry::ToolEntry::new(
                tatarus_core::ToolName::parse("annotate_record").unwrap(),
                definition,
                pin,
                scope("records:write"),
            )
            .with_effect(Effect::Additive)
            .with_action_classes(vec![tatarus_core::ActionClass::InternalRecord])
            .with_source_labels(tatarus_registry::SourceLabels::new(false, false))
            .with_output_zone(tatarus_core::DataZone::Zone2)
            .with_idempotent(true);
            annotation.record_argument = Some("record_id".to_owned());
            annotation.idempotency_key_argument = Some("idempotency_key".to_owned());
            annotation.preview_supported = Some(true);
            annotation.backend_enforces_preview_digest = true;
            let undo_definition = tatarus_canon::from_serde_json(&json!({
                "name": "retract_annotation",
                "description": "Operator retraction of a specific note on a record.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "record_id": {"type": "string"},
                        "note_id": {"type": "integer"}
                    },
                    "required": ["record_id", "note_id"],
                    "additionalProperties": false
                }
            }))
            .unwrap();
            let undo_pin = tatarus_registry::pin::pin_tool_definition(&undo_definition).unwrap();
            let undo = tatarus_registry::ToolEntry::new(
                tatarus_core::ToolName::parse("retract_annotation").unwrap(),
                undo_definition,
                undo_pin.clone(),
                scope("records:retract"),
            )
            .with_effect(Effect::Destructive)
            .with_action_classes(vec![tatarus_core::ActionClass::InternalRecord]);
            annotation.undo_tool = Some(undo.name.clone());
            annotation.undo_evidence = Some(UndoEvidence {
                conformance_report: sha256(b"fixture: records annotation and operator retraction"),
                forward_pin: annotation.pin.clone(),
                undo_pin,
                image_digest,
                review_due_at,
            });
            backend.tools.push(annotation);
            backend.tools.push(undo);
        }
        let mut agent_entry = AgentEntry::new(
            BackendName::parse(AGENT_NAME).unwrap(),
            agent(),
            ResourceUri::parse(AGENT_RESOURCE).unwrap(),
            PersonId::parse("person:owner-1").unwrap(),
        )
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_autonomy_level(tatarus_core::AutonomyLevel::L3)
        .with_state_isolation(StateIsolation::SingleUser);
        agent_entry.grants = vec![Grant {
            backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
            scopes: if write_fixture() {
                vec![scope("records:read"), scope("records:write")]
            } else {
                vec![scope("records:read")]
            },
        }];
        let mut edge_entry = EdgeEntry::new(
            BackendName::parse("edge-main").unwrap(),
            edge(),
            "https://idp.dev.example",
        );
        edge_entry.client_ids = vec!["edge-web".to_owned()];
        edge_entry.may_start = vec![BackendName::parse(AGENT_NAME).unwrap()];
        // Load the original signed route shape through the Registry decoder.
        // An absent assurance profile must retain the Registry's restrictive default.
        let route: RouteEntry = serde_json::from_value(serde_json::json!({
            "id": ROUTE,
            "namespace": finance,
            "backend": CONNECTOR_NAME,
            "asynchronous": false,
        }))
        .unwrap();

        let mut file = RegistryFile::new(1, domain(), now())
            .with_backend(backend)
            .with_agent(agent_entry)
            .with_edge(edge_entry)
            .with_route(route);
        if write_fixture() {
            // Named only so the vault broker has a backend in this tenant.
            // The records connector keeps its own token credential.
            let billing = BackendEntry::new(
                BackendName::parse("billing").unwrap(),
                finance.clone(),
                spiffe("finance", "billing"),
                "billing.finance.svc.cluster.local:8443".to_owned(),
                ResourceUri::parse("https://billing.internal/mcp").unwrap(),
            )
            .with_agentic(false)
            .with_trust_tier(TrustTier::new(1).unwrap())
            .with_revocation_check(RevocationCheck::OrderedWithCommit)
            .with_image(repository, image_digest)
            .with_review(ReviewPolicy::new(
                PersonId::parse("person:owner-1").unwrap(),
                review_due_at,
            ));
            file = file.with_backend(billing).with_approver(write_approver());
        }
        file
    }

    fn signed_registry(&self, file: &RegistryFile) -> Vec<u8> {
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        canonical_bytes_of(&sign_registry(file, &signers).unwrap()).unwrap()
    }

    /// The platform policy bundle contains the release floor and the finance
    /// team, proved against `schema` and signed by both reviewers.
    fn policy_bundle(&self, schema: &PolicySchema) -> Envelope {
        let signers: [&dyn Signer; 2] = [&self.reviewer_a, &self.reviewer_b];
        let (envelope, _report, _signers) = sign_platform_bundle(SignPlatformRequest {
            trust_domain: domain(),
            version: BundleVersion(1),
            schema,
            floor_cedar: FLOOR_POLICY.to_owned(),
            teams: vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: TEAM_POLICY.to_owned(),
            }],
            previous_floor: None,
            floor_exceptions: Vec::new(),
            inventory: &TeamInventory::default(),
            recorded_corpus: &[],
            roots: &self.roots,
            signers: &signers,
            as_of: now(),
        })
        .unwrap();
        envelope
    }

    /// A chain that certifies `key` as the audit key of `subject`, from the
    /// deployment's enrolment root, valid for some hours around `at`.
    fn node_chain(&self, subject: &SpiffeId, key: PublicKey, at: UnixMillis) -> NodeChain {
        let hour = Duration::from_secs(60 * 60);
        let enrolment_id = spiffe("tatarus-system", "enrolment");
        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_certificate = issue_key_certificate(
            &self.km,
            RootKeyClass::Enrolment,
            &enrolment_id,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment_id.clone(),
                pod_uid: None,
                issued_at: at.minus(hour.saturating_mul(2)),
                not_before: at.minus(hour.saturating_mul(2)),
                not_after: at.plus(hour.saturating_mul(10)),
            },
        )
        .unwrap();
        issue_node_certificate(
            &enrolment_key,
            &enrolment_certificate,
            NodeCertificateRequest {
                key,
                subject: subject.clone(),
                pod_uid: None,
                issued_at: at.minus(hour),
                not_before: at.minus(hour),
                not_after: at.plus(hour.saturating_mul(9)),
            },
        )
        .unwrap()
    }
}
fn label(input: &str) -> bool {
    !input.is_empty()
        && input.len() <= 63
        && !input.starts_with('-')
        && !input.ends_with('-')
        && input
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn generate_read_fixture() -> Result<()> {
    let output =
        std::path::PathBuf::from(std::env::var_os("FIXTURE_OUTPUT").context("FIXTURE_OUTPUT")?);
    let metadata = output.symlink_metadata()?;
    ensure!(
        output.is_absolute()
            && metadata.is_dir()
            && metadata.permissions().mode() & 0o077 == 0
            && output.read_dir()?.next().is_none(),
        "provide an empty, private output directory with an absolute path"
    );
    let release = std::env::var("FIXTURE_RELEASE").context("FIXTURE_RELEASE")?;
    let namespace = std::env::var("FIXTURE_NAMESPACE").context("FIXTURE_NAMESPACE")?;
    ensure!(
        label(&release) && release.len() <= 53 && label(&namespace),
        "invalid Helm release or Kubernetes namespace"
    );
    let image = std::env::var("FIXTURE_SERVICE_IMAGE").context("FIXTURE_SERVICE_IMAGE")?;
    let (repo, digest) = image
        .split_once("@sha256:")
        .context("expected repository@sha256:digest")?;
    let repo = ImageRepository::parse(repo)?;
    let digest = Sha256Digest::from_hex(digest)?;
    let client_image = Sha256Digest::from_hex(&std::env::var("FIXTURE_CLIENT_IMAGE_SHA256")?)?;
    // Claim the empty directory once. Only the first concurrent generator may proceed.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(output.join("private"))?;
    fs::create_dir_all(output.join("inputs/secrets"))?;
    for name in ["entry", "freshness"] {
        let seed = Zeroizing::new(tatarus_crypto::random::random_array::<32>()?);
        let key = signing_key_from_seed(&seed)?;
        write(
            output
                .join("inputs/secrets/revocation")
                .join(format!("{name}.key")),
            seed.as_ref(),
        );
        write(
            output
                .join("inputs/configs/revocation")
                .join(format!("{name}.pub")),
            key.public_key().as_bytes(),
        );
    }
    let fixture = Fixture::new(&output);
    let store = |role: &str, name: &str, data: &[u8]| {
        write(output.join("inputs/configs").join(role).join(name), data)
    };
    let seed = |role: &str, name: &str, data: &[u8]| {
        write(output.join("inputs/secrets").join(role).join(name), data)
    };
    let cluster = "local-drill";
    let authority = spiffe("rehearsal", "authority");
    let reader_policy = json!({
        "cluster": cluster, "version": 1, "authority": authority,
        "readers": [engine(), token_service_id(), spiffe("rehearsal","reader-0")],
    });
    let rev_bytes = tatarus_trust::sign_statement(
        tatarus_trust::payload_type::REVOCATION_READERS,
        &canonical_bytes_of(&reader_policy).unwrap(),
        &[&fixture.admin],
    )
    .unwrap();
    store("revocation", "trust-roots.json", &fixture.roots_bytes);
    store(
        "revocation",
        "readers.dsse.json",
        &canonical_bytes_of(&rev_bytes).unwrap(),
    );
    let wal_ids: BTreeSet<_> = (0..3)
        .map(|n| spiffe("tatarus-system", &format!("wal-{n}")))
        .collect();
    let engine_writes = if write_fixture() {
        vec![
            StatementKind::TaskGrant,
            StatementKind::DispatchIntent,
            StatementKind::DispatchOutcome,
        ]
    } else {
        vec![
            StatementKind::DispatchIntent,
            StatementKind::DispatchOutcome,
        ]
    };
    let access = WalAccess::new()
        .allow_writer(engine(), engine_writes)
        .allow_writer(
            token_service_id(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_reader(token_service_id());
    let data = sign_access_document(1, cluster, &wal_ids, &access, &[&fixture.admin]).unwrap();
    // Pin the verified payload common to all WAL replicas. The envelope
    // bytes include the signatures and have a different hash.
    let access = tatarus_wal::SignedAccess::load(&data, &fixture.roots, now())?;
    write(
        output.join("wal-pins.json"),
        &canonical_bytes_of(&json!({
            "accessVersion": access.version().to_string(),
            "accessSha256": access.digest().to_hex(),
        }))?,
    );
    write(
        output.join("wal-access-sha256.txt"),
        format!("{}\n", access.digest().to_hex()).as_bytes(),
    );
    let pin = sha256(&fixture.roots_bytes);
    let identity = json!({
        "certificate_chain": "/run/tatarus/identity/tls.crt",
        "private_key": "/run/tatarus/identity/tls.key",
        "trust_bundle": "/run/tatarus/identity/ca.crt",
    });
    store(
        "revocation",
        "network.json",
        &canonical_bytes_of(&json!({
            "bind": "0.0.0.0:8443",
            "identity": identity,
            "trust_roots": "/run/tatarus/config/trust-roots.json",
            "trust_roots_sha256": pin,
            "reader_policy": "/run/tatarus/config/readers.dsse.json"
        }))?,
    );
    for n in 0..3 {
        let role = format!("wal-{n}");
        store(&role, "access.json", &data);
        store(&role, "trust-roots.json", &fixture.roots_bytes);
        let config = json!({
            "bind":"0.0.0.0:8443", "deployment":cluster, "identity":identity,
            "trust_roots":"/run/tatarus/config/trust-roots.json", "trust_roots_sha256":pin,
            "access":"/run/tatarus/config/access.json",
            "log_dir":"/var/lib/tatarus/private/log", "state_dir":"/var/lib/tatarus/private/guard",
            "test_environment_evaluation_custody": write_fixture(),
        });
        store(&role, "wal.json", &canonical_bytes_of(&config)?);
    }
    if write_fixture() {
        let task_dir = output.join("inputs/annotation-task-keys");
        fs::create_dir_all(&task_dir)?;
        for name in ["workflow", "entitlement", "sender"] {
            let key = SigningKey::generate(SignatureAlgorithm::Es256)?;
            write(
                task_dir.join(format!("{name}.key")),
                key.to_pkcs8()?.as_slice(),
            );
            write(
                output
                    .join("inputs/configs/processor")
                    .join(format!("{name}.der")),
                &key.public_key().to_spki_der(),
            );
        }
        write(
            output.join("write-custody.txt"),
            b"test-environment evaluation custody; not a human approval\n",
        );
    }
    let catalog = signed_catalog(
        client_image,
        &fixture.roots,
        [&fixture.reviewer_a, &fixture.reviewer_b],
    );
    let service = TokenService::new(
        token_service_id(),
        issuer(),
        SignatureAlgorithm::Es256,
        &fixture.km,
        SignedEntryCatalog::load_from_bytes(&catalog, &fixture.roots, 2, now()).unwrap(),
        now(),
    )
    .unwrap();
    for role in ["tokend", "processor", "connector"] {
        store(role, "trust-roots.json", &fixture.roots_bytes);
    }
    for role in ["tokend", "connector"] {
        store(role, "catalog.json", &catalog);
    }
    for role in ["processor", "connector"] {
        store(
            role,
            "working-certificates.json",
            &canonical_bytes_of(&service.published_working_certificates()).unwrap(),
        );
    }
    for role in ["processor", "tokend"] {
        for name in ["entry.pub", "freshness.pub"] {
            store(
                role,
                name,
                &fs::read(output.join("inputs/configs/revocation").join(name)).unwrap(),
            );
        }
    }
    let cred = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    seed("tokend", "node.key", &cred.to_pkcs8().unwrap());
    store(
        "tokend",
        "node-chain.json",
        &canonical_bytes_of(&fixture.node_chain(&token_service_id(), cred.public_key(), now()))
            .unwrap(),
    );
    let node_seed = Zeroizing::new(tatarus_crypto::random::random_array::<32>()?);
    seed("processor", "node.key", node_seed.as_ref());
    store(
        "processor",
        "node-chain.json",
        &canonical_bytes_of(&fixture.node_chain(
            &engine(),
            signing_key_from_seed(&node_seed).unwrap().public_key(),
            now(),
        ))
        .unwrap(),
    );
    let peers: Vec<_> = (0..3)
        .map(|n| {
            json!({
                "host":format!("{release}-wal-{n}"), "port":8443,
                "identity":spiffe("tatarus-system",&format!("wal-{n}")),
            })
        })
        .collect();
    let token_config = json!({
        "bind":"0.0.0.0:8443", "identity":identity,
        "trust_roots":"/run/tatarus/config/trust-roots.json", "trust_roots_sha256":pin,
        "issuer":issuer(), "entry_catalog":"/run/tatarus/config/catalog.json",
        "entry_catalog_reviewers":2, "key_store":"/run/tatarus/keystore",
        "state_dir":"/var/lib/tatarus/private",
        "receipt_wal":{
            "replicas":peers, "quorum":2, "node_key":"/run/tatarus/identity/node.key",
            "node_chain":"/run/tatarus/config/node-chain.json", "deadline_ms":2000
        },
        "revocation":{
            "host":format!("{release}-revocation"), "port":8443, "authority":authority,
            "cluster":cluster, "entry_key":"/run/tatarus/config/entry.pub",
            "freshness_key":"/run/tatarus/config/freshness.pub"
        },
        "intent_feed":{
            "replica":peers.first().context("WAL peer")?,
            "grants":[{"workload":engine(),"kinds":["dispatch_intent","dispatch_outcome"]},
                      {"workload":token_service_id(),"kinds":["mint_record","approval_use"]}],
            "poll_ms":200
        },
        "request_timeout_ms":2000
    });
    store(
        "tokend",
        "tokend.json",
        &canonical_bytes_of(&token_config).unwrap(),
    );
    store(
        "connector",
        "versions.json",
        &canonical_bytes_of(
            &json!({"registry_version":1,"policy_bundle_versions":{"platform":1,"finance":1}}),
        )
        .unwrap(),
    );
    let address = format!("{release}-connector.{namespace}.svc.cluster.local:8443");
    let registry = Fixture::registry_file(address, repo, digest);
    let signed = fixture.signed_registry(&registry);
    let guard = VersionGuard::open(&output.join("private/version-guard")).unwrap();
    let loaded = Registry::load(&signed, &fixture.roots, &guard, now()).unwrap();
    let schema = generate_policy_schema(&loaded).unwrap();
    let bundle = fixture.policy_bundle(&schema);
    store("processor", "registry.json", &signed);
    store(
        "processor",
        "policy-bundle.json",
        &canonical_bytes_of(&bundle).unwrap(),
    );
    write(
        output.join("trust-root-sha256.txt"),
        format!("{pin}\n").as_bytes(),
    );
    Ok(())
}

/// Issue the Pod-bound workload credentials after scheduling. The disposable CA key only
/// exists in this process. All roles belong to this one private engineering fixture.
fn issue_workload_identities() -> Result<()> {
    use tatarus_core::PodUid;
    use tatarus_devpki::DevCa;

    let directory =
        std::path::PathBuf::from(std::env::var_os("FIXTURE_OUTPUT").context("FIXTURE_OUTPUT")?);
    let metadata = directory.symlink_metadata()?;
    ensure!(
        directory.is_absolute() && metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "use a private output directory"
    );
    let release = std::env::var("FIXTURE_RELEASE")?;
    ensure!(
        label(&release) && release.len() <= 53,
        "invalid release name"
    );
    let path = std::env::var_os("FIXTURE_POD_UIDS").context("FIXTURE_POD_UIDS")?;
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(8193).read_to_end(&mut bytes)?;
    let pods: BTreeMap<String, PodUid> =
        tatarus_canon::parse_as(&bytes, &tatarus_canon::Limits::new(8192, 3, 64))?;
    let mut names = vec![
        ("gateway", "gateway", spiffe("gateway", "envoy")),
        ("processor", "processor-0", engine()),
        ("envoy-client", "gateway", envoy_client()),
        ("connector", "connector-0", connector()),
        ("tokend", "tokend-0", token_service_id()),
        (
            "revocation",
            "revocation-0",
            spiffe("rehearsal", "authority"),
        ),
        ("reader-0", "smoke-client", spiffe("rehearsal", "reader-0")),
        ("agent", "smoke-client", agent()),
        ("edge", "smoke-client", edge()),
    ];
    for (name, pod) in [
        ("wal-0", "wal-0-0"),
        ("wal-1", "wal-1-0"),
        ("wal-2", "wal-2-0"),
    ] {
        names.push((name, pod, spiffe("tatarus-system", name)));
    }
    let expected: BTreeSet<_> = names
        .iter()
        .map(|(_, pod, _)| format!("{release}-{pod}"))
        .collect();
    ensure!(
        pods.keys().cloned().collect::<BTreeSet<_>>() == expected
            && pods.values().collect::<BTreeSet<_>>().len() == expected.len(),
        "supply the nine distinct observed workload and smoke-client Pod UIDs"
    );
    let output = directory.join("identities");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&output)
        .context("new identity directory")?;
    let ca = DevCa::generate(&domain())?;
    for (role, pod, id) in names {
        let uid = pods
            .get(&format!("{release}-{pod}"))
            .context("missing Pod")?;
        let svid = ca.issue_workload(&id, Some(uid), Duration::from_secs(3 * 3600), now())?;
        let role_dir = output.join(role);
        write(role_dir.join("tls.crt"), svid.cert_chain_pem().as_bytes());
        write(role_dir.join("tls.key"), svid.private_key_pem().as_bytes());
        write(role_dir.join("ca.crt"), ca.bundle_pem().as_bytes());
    }
    if write_fixture() {
        // Adapter listeners are not Pod-bound. They share the development CA.
        for (role, id) in [
            ("openfga", spiffe("fga", "openfga")),
            ("vault", spiffe("vault", "vault")),
            ("session", spiffe("identity", "session")),
            ("notifier", spiffe("delivery", "notifier")),
        ] {
            let svid = ca.issue_workload(&id, None, Duration::from_secs(3 * 3600), now())?;
            let role_dir = output.join(role);
            write(role_dir.join("tls.crt"), svid.cert_chain_pem().as_bytes());
            write(role_dir.join("tls.key"), svid.private_key_pem().as_bytes());
            write(role_dir.join("ca.crt"), ca.bundle_pem().as_bytes());
        }
    }
    // Staging consumes only a completed identity generation.
    write(
        output.join("ca-sha256.txt"),
        format!("{}\n", sha256(ca.bundle_pem().as_bytes())).as_bytes(),
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().context("use generate or issue")?;
    ensure!(args.next().is_none(), "expected exactly one mode");
    if mode == "generate" {
        generate_read_fixture()
    } else if mode == "issue" {
        issue_workload_identities()
    } else {
        anyhow::bail!("use generate for signed inputs or issue for observed Pod identities")
    }
}
