//! Prepare signed inputs for a disposable, read-only Helm exercise.
//!
//! `generate-authority` and `generate-authority-review` add a hosted Approval
//! Desk to exercise refusals. Both discard the test approver signing key at
//! creation. The review mode includes the classified annotation for the
//! policy denial, but the Token Service still grants only reads.
//!
//! The separate `generate-test-write` command creates offline test material only.
//! It neither commissions a workload nor signs an annotation or an approval.
//!
//! Static fixture values and signatures are asserted like other integration-test fixtures.
//! Operator-supplied paths, image pins and Pod observations return descriptive errors.
#![allow(clippy::unwrap_used)]
#[path = "../tests/common/mod.rs"]
mod common;
use anyhow::{Context, Result, ensure};
use common::deployment::{
    AGENT_NAME, AGENT_RESOURCE, CONNECTOR_NAME, CONNECTOR_RESOURCE, FLOOR_POLICY, READ_TOOL, ROUTE,
    SELF_SCOPE, floor_probe, rc2_team_policy, scope, tool,
};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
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
    AgentEntry, ApproverEntry, BackendEntry, Credential, CredentialId, EdgeEntry, Grant,
    ImageRepository, Registry, RegistryFile, ReviewPolicy, RouteEntry, StateIsolation,
    sign_registry,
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
/// The audit reader. It reads the receipt log and holds no write grant.
fn auditor() -> SpiffeId {
    spiffe("audit", "wal-reader")
}
fn domain() -> TrustDomain {
    TrustDomain::parse(DOMAIN).unwrap()
}
fn issuer() -> ResourceUri {
    ResourceUri::parse("https://tokens.dev.example").unwrap()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureMode {
    Read,
    AuthorityRefusals,
    FloorDenial,
    PolicyReview {
        conformance_report: Sha256Digest,
        authority: bool,
    },
    OfflineWrite,
}

impl FixtureMode {
    fn hosted_desk(self) -> bool {
        matches!(
            self,
            Self::AuthorityRefusals
                | Self::PolicyReview {
                    authority: true,
                    ..
                }
        )
    }
}

fn signed_catalog(
    client_image: Sha256Digest,
    roots: &TrustRoots,
    reviewers: [&SigningKey; 2],
    mode: FixtureMode,
) -> Vec<u8> {
    let finance = Namespace::parse("finance").unwrap();
    let write = mode == FixtureMode::OfflineWrite;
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
            read_only_tools: if mode == FixtureMode::FloorDenial {
                BTreeMap::new()
            } else {
                BTreeMap::from([(
                    tatarus_core::ToolName::parse(READ_TOOL).unwrap(),
                    scope("records:read"),
                )])
            },
            high_impact_tools: if mode == FixtureMode::FloorDenial {
                BTreeSet::from([tatarus_core::ToolName::parse(READ_TOOL).unwrap()])
            } else if write {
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
        Self::with_test_signers(base, Vec::new())
    }

    fn with_test_signers(base: &Path, extra: Vec<TrustSigner>) -> Self {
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
        let mut doc = TrustRootsDocument {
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
        doc.signers.extend(extra);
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
        mode: FixtureMode,
    ) -> RegistryFile {
        let finance = Namespace::parse("finance").unwrap();
        let review_due_at = now().plus(Duration::from_secs(24 * 3600));
        // The connector never reads the revocation list, so it claims no ordering.
        // The policy review is the exception, and what it states is not true: without
        // it the Registry refuses the annotation before the floor is asked (QL-18).
        let revocation_check = if matches!(mode, FixtureMode::PolicyReview { .. }) {
            RevocationCheck::OrderedWithCommit
        } else {
            RevocationCheck::NotOrdered
        };
        let mut backend = BackendEntry::new(
            BackendName::parse(CONNECTOR_NAME).unwrap(),
            finance.clone(),
            connector(),
            address,
            ResourceUri::parse(CONNECTOR_RESOURCE).unwrap(),
        )
        .with_agentic(false)
        .with_trust_tier(TrustTier::new(1).unwrap())
        .with_revocation_check(revocation_check)
        .with_image(repository, image_digest)
        .with_review(ReviewPolicy::new(
            PersonId::parse("person:owner-1").unwrap(),
            review_due_at,
        ));
        backend.tools = vec![if mode == FixtureMode::FloorDenial {
            floor_probe()
        } else {
            tool(READ_TOOL, "records:read", Effect::ReadOnly)
        }];
        if let FixtureMode::PolicyReview {
            conformance_report, ..
        } = mode
        {
            // Only the isolated negative control exercises the write definition.
            // Gate 4 needs the same revision's reviewed connector checks. Neither
            // the catalog nor the backend grants a write in this installation.
            backend = backend.with_commit_authorization(tatarus_registry::CommitAuthorization {
                verifies_approval: true,
                checks_version: true,
                records_operation_and_approval: true,
                conformance_report,
                image_digest,
                review_due_at,
            });
            backend
                .tools
                .push(common::deployment::classified_annotation());
        }
        if mode == FixtureMode::OfflineWrite {
            let mut annotation = tool("annotate_record", "records:write", Effect::Additive);
            annotation.definition = tatarus_canon::from_serde_json(
                &tatarus_connector::tools::Tool::AnnotateRecord.definition(),
            )
            .unwrap();
            annotation.pin =
                tatarus_registry::pin::pin_tool_definition(&annotation.definition).unwrap();
            annotation.record_argument = Some("record_id".to_owned());
            annotation.idempotency_key_argument = Some("idempotency_key".to_owned());
            backend.tools.push(annotation);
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
            scopes: if matches!(
                mode,
                FixtureMode::OfflineWrite | FixtureMode::PolicyReview { .. }
            ) {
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

        RegistryFile::new(1, domain(), now())
            .with_backend(backend)
            .with_agent(agent_entry)
            .with_edge(edge_entry)
            .with_route(route)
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
                cedar: rc2_team_policy(),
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

    /// Try each version 2 publication while the two ephemeral signers still
    /// exist. Never persist a candidate, a counterexample or a private key.
    fn check_publication(&self, bundle: &Envelope, schema: &PolicySchema) -> Result<Vec<u8>> {
        use common::floor_cases::{FloorPublisher, floor_cases, replayed_calls};
        use tatarus_pap::bundle::{PolicyBundleKind, verify_policy_bundle_envelope};

        let as_of = now();
        let (doc, _) = verify_policy_bundle_envelope(bundle, &self.roots, as_of)?;
        let PolicyBundleKind::Platform {
            floor_cedar,
            teams,
            floor_exceptions,
        } = doc.kind
        else {
            anyhow::bail!("expected the initial platform policy");
        };
        ensure!(
            doc.version == 1
                && !doc.is_rollback
                && doc.trust_domain == domain()
                && doc.policy_schema == schema.text()
                && floor_cedar == FLOOR_POLICY
                && floor_exceptions.is_empty(),
            "unexpected policy predecessor"
        );
        // This is a deterministic challenge corpus, never a field recording.
        let mut corpus = replayed_calls(&agent());
        for input in &mut corpus {
            input.context.input = json!({"record_id": "sample-1"});
            input.context.arg_zones = json!({"record_id": 1});
        }
        let publisher = FloorPublisher {
            trust_domain: domain(),
            roots: &self.roots,
            signers: [&self.reviewer_a, &self.reviewer_b],
            schema,
            corpus: &corpus,
            as_of,
        };
        let mut results = BTreeMap::new();
        for case in floor_cases() {
            let result = publisher.publish_over(&case, &floor_cedar, teams.clone());
            let check = result.as_ref().map(|reason| reason.found_by);
            ensure!(
                check == case.refused_by,
                "wrong publication outcome for {}",
                case.name
            );
            results.insert(case.name, check.map_or("signed", |kind| kind.as_str()));
        }
        Ok(canonical_bytes_of(&json!({
            "floor_sha256": sha256(floor_cedar.as_bytes()).to_hex(),
            "bundle_sha256": sha256(&canonical_bytes_of(bundle)?).to_hex(),
            "corpus": "synthetic",
            "results": results,
        }))?)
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

fn signed_access(fixture: &Fixture, cluster: &str, mode: FixtureMode) -> Result<Vec<u8>> {
    let wal_ids: BTreeSet<_> = (0..3)
        .map(|n| spiffe("tatarus-system", &format!("wal-{n}")))
        .collect();
    let mut engine_writes = vec![
        StatementKind::DispatchIntent,
        StatementKind::DispatchOutcome,
    ];
    if mode == FixtureMode::OfflineWrite {
        engine_writes.push(StatementKind::TaskGrant);
    }
    let mut access = WalAccess::new()
        .allow_writer(engine(), engine_writes)
        .allow_writer(
            token_service_id(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_reader(token_service_id());
    if mode != FixtureMode::OfflineWrite {
        access = access.allow_reader(auditor());
    }
    Ok(sign_access_document(
        1,
        cluster,
        &wal_ids,
        &access,
        &[&fixture.admin],
    )?)
}

/// Keep the signing roots temporary and the three task keys private. Export no
/// service configuration or Pod credentials that the commissioning path could use.
fn generate_offline_write(
    output: &Path,
    repo: ImageRepository,
    digest: Sha256Digest,
    client_image: Sha256Digest,
) -> Result<()> {
    let mode = FixtureMode::OfflineWrite;
    let scratch = tempfile::tempdir_in(output.join("private"))?;
    fs::create_dir_all(scratch.path().join("inputs/secrets"))?;
    let fixture = Fixture::new(scratch.path());
    let catalog = signed_catalog(
        client_image,
        &fixture.roots,
        [&fixture.reviewer_a, &fixture.reviewer_b],
        mode,
    );
    SignedEntryCatalog::load_from_bytes(&catalog, &fixture.roots, 2, now())?;
    let registry = Fixture::registry_file("offline.invalid:8443".to_owned(), repo, digest, mode);
    let signed = fixture.signed_registry(&registry);
    let guard = VersionGuard::open(&scratch.path().join("version-guard"))?;
    Registry::load(&signed, &fixture.roots, &guard, now())?;
    let access = signed_access(&fixture, "offline-test-write", mode)?;
    tatarus_wal::SignedAccess::load(&access, &fixture.roots, now())?;
    write(output.join("trust-roots.json"), &fixture.roots_bytes);
    write(output.join("registry.json"), &signed);
    write(output.join("catalog.json"), &catalog);
    write(output.join("access.json"), &access);
    drop(fixture);
    scratch.close()?;

    let task_keys = output.join("private/annotation-task-keys");
    fs::DirBuilder::new().mode(0o700).create(&task_keys)?;
    for name in ["workflow", "entitlement", "sender"] {
        let key = SigningKey::generate(SignatureAlgorithm::Es256)?;
        write(task_keys.join(format!("{name}.key")), &key.to_pkcs8()?);
        write(
            output
                .join("annotation-task-pins")
                .join(format!("{name}.der")),
            &key.public_key().to_spki_der(),
        );
    }
    write(
        output.join("write-custody.json"),
        &canonical_bytes_of(&json!({
            "custody": "test-environment evaluation custody",
            "human_approval": false,
            "note": "not a human approval"
        }))?,
    );
    Ok(())
}

fn fixture_inputs() -> Result<(
    std::path::PathBuf,
    ImageRepository,
    Sha256Digest,
    Sha256Digest,
)> {
    let output =
        std::path::PathBuf::from(std::env::var_os("FIXTURE_OUTPUT").context("FIXTURE_OUTPUT")?);
    let metadata = output.symlink_metadata()?;
    ensure!(
        output.is_absolute()
            && metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0
            && output.read_dir()?.next().is_none(),
        "provide an empty, private output directory with an absolute path"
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
    Ok((output, repo, digest, client_image))
}

const DESK_RP: &str = "approve.drill.example";

/// The Desk requires an enrolled public key before it can start. No caller
/// can use this enrollment to approve a task or a write. Only the public
/// key survives this expression, and the fixture never issues an assertion.
fn refusal_only_approver() -> Result<ApproverEntry> {
    let public_key = SigningKey::generate(SignatureAlgorithm::Es256)?.public_key();
    Ok(ApproverEntry {
        person: PersonId::parse("person:fixture-no-approval")?,
        user: None,
        credentials: vec![Credential {
            credential_id: CredentialId::parse(&tatarus_crypto::b64url_encode(
                &tatarus_crypto::random::random_array::<32>()?,
            ))?,
            public_key,
            rp_id: DESK_RP.to_owned(),
            enrolled_at: now(),
        }],
        revoked: false,
    })
}

fn generate_read_fixture(mode: FixtureMode) -> Result<()> {
    let release = std::env::var("FIXTURE_RELEASE").context("FIXTURE_RELEASE")?;
    let namespace = std::env::var("FIXTURE_NAMESPACE").context("FIXTURE_NAMESPACE")?;
    ensure!(
        label(&release) && release.len() <= 53 && label(&namespace),
        "invalid Helm release or Kubernetes namespace"
    );
    let (output, repo, digest, client_image) = fixture_inputs()?;
    read_inputs(
        &output,
        &release,
        &namespace,
        repo,
        digest,
        client_image,
        mode,
    )
}

fn read_inputs(
    output: &Path,
    release: &str,
    namespace: &str,
    repo: ImageRepository,
    digest: Sha256Digest,
    client_image: Sha256Digest,
    mode: FixtureMode,
) -> Result<()> {
    ensure!(mode != FixtureMode::OfflineWrite, "expected a read fixture");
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
    // Only this disposable rehearsal needs test signers for a publication
    // after the first real read. Neither key enters any Pod, config, report
    // or artifact. These are separate identities under one administrator.
    let fixture = if matches!(mode, FixtureMode::PolicyReview { .. }) {
        let key_dir = output.join("publication-keys");
        fs::DirBuilder::new().mode(0o700).create(&key_dir)?;
        let mut people = Vec::new();
        for (name, subject) in [("first", "person:7f3a9c04"), ("second", "person:7f3a9c05")] {
            let seed = Zeroizing::new(tatarus_crypto::random::random_array::<32>()?);
            let signer = signing_key_from_seed(&seed)?;
            write(key_dir.join(name), seed.as_ref());
            people.push(TrustSigner {
                subject: PersonId::parse(subject)?,
                key: signer.public_key(),
                roles: BTreeSet::from([Role::PolicySigner]),
                not_after: now().plus(Duration::from_secs(3 * 3600)),
            });
        }
        Fixture::with_test_signers(output, people)
    } else {
        Fixture::new(output)
    };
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
    let data = signed_access(&fixture, cluster, mode)?;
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
        });
        store(&role, "wal.json", &canonical_bytes_of(&config)?);
    }
    let catalog = signed_catalog(
        client_image,
        &fixture.roots,
        [&fixture.reviewer_a, &fixture.reviewer_b],
        mode,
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
    // The audit reader lists the records of all three replicas with
    // `tatarusctl export-wal`. Its Pod stages these files and its identity
    // under the paths the configuration names.
    store("auditor", "access.json", &data);
    store("auditor", "trust-roots.json", &fixture.roots_bytes);
    // The audit Pod has no access to the namespace that holds service Secrets.
    // Resolve each WAL Service there without relying on a client DNS search path.
    let mut audit_peers = peers.clone();
    for (index, peer) in audit_peers.iter_mut().enumerate() {
        peer["host"] = json!(format!(
            "{release}-wal-{index}.{namespace}.svc.cluster.local"
        ));
    }
    let export_config = json!({
        "identity":{
            "certificate_chain":"/run/tatarus/identity/tls.crt",
            "private_key":"/run/tatarus/identity/tls.key",
            "trust_bundle":"/run/tatarus/identity/ca.crt",
            "spiffe_id":auditor()
        },
        "trust_roots":"/run/tatarus/config/trust-roots.json", "trust_roots_sha256":pin,
        "access":"/run/tatarus/config/access.json", "deployment":cluster,
        "replicas":audit_peers, "state_dir":"/var/lib/tatarus/private",
        "max_copies":1000, "deadline_ms":20000
    });
    store(
        "auditor",
        "export.json",
        &canonical_bytes_of(&export_config).unwrap(),
    );
    let mut token_config = json!({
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
            "all_replicas":true,
            "grants":[{"workload":engine(),"kinds":["dispatch_intent","dispatch_outcome"]},
                      {"workload":token_service_id(),"kinds":["mint_record","approval_use"]}],
            "poll_ms":200
        },
        "request_timeout_ms":2000
    });
    if mode.hosted_desk() {
        // The sole issuer and Desk ceremony roles receive no workload
        // certificates. There is no notification service for this fixture.
        let master = Zeroizing::new(tatarus_crypto::random::random_array::<32>()?);
        seed(
            "tokend-approval-code-master",
            "code-master.key",
            master.as_ref(),
        );
        let settings = token_config.as_object_mut().context("tokend config")?;
        settings.insert("replay".into(), json!("single_replica_memory"));
        settings.insert("approval_desk".into(), json!({
            "bind":"0.0.0.0:8444", "origin":format!("https://{DESK_RP}"), "rp_id":DESK_RP,
            "registry":"/run/tatarus/config/registry.json",
            "code_master_secret":"/run/tatarus/approval/code-master.key",
            "intake_callers":[engine()],
            "ceremony_callers":[spiffe("tatarus-system", "approval-verifier")],
            "notifier":{
                "host":"notifier.invalid", "port":8443, "identity":spiffe("authority", "notifier"),
                "path":"/v1/approval-notices", "timeout_ms":2000
            },
            "authenticator_counter":"single_replica_memory"
        }));
    }
    if matches!(mode, FixtureMode::PolicyReview { .. }) {
        token_config
            .as_object_mut()
            .context("expected a Token Service configuration object")?
            .insert("test_environment_delegation_check".to_owned(), json!(true));
    }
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
    let mut registry = Fixture::registry_file(address, repo, digest, mode);
    if mode.hosted_desk() {
        registry = registry.with_approver(refusal_only_approver()?);
    }
    let signed = fixture.signed_registry(&registry);
    let guard = VersionGuard::open(&output.join("private/version-guard")).unwrap();
    let loaded = Registry::load(&signed, &fixture.roots, &guard, now()).unwrap();
    let schema = generate_policy_schema(&loaded).unwrap();
    let bundle = fixture.policy_bundle(&schema);
    write(
        output.join("publication-checks.json"),
        &fixture.check_publication(&bundle, &schema)?,
    );
    if mode.hosted_desk() {
        store("tokend", "registry.json", &signed);
    }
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
        directory.is_absolute()
            && metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0,
        "use a private output directory"
    );
    ensure!(
        !directory.join("write-custody.json").try_exists()?,
        "offline test write material cannot receive workload identities"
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
        ("auditor", "auditor", auditor()),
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
        "supply the ten distinct observed workload, smoke-client and auditor Pod UIDs"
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
    // Staging consumes only a completed identity generation.
    write(
        output.join("ca-sha256.txt"),
        format!("{}\n", sha256(ca.bundle_pem().as_bytes())).as_bytes(),
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().context(
        "use generate, generate-authority, generate-floor-denial, generate-policy-review, generate-authority-review, generate-test-write or issue",
    )?;
    ensure!(args.next().is_none(), "expected exactly one mode");
    if mode == "generate" {
        generate_read_fixture(FixtureMode::Read)
    } else if mode == "generate-authority" {
        generate_read_fixture(FixtureMode::AuthorityRefusals)
    } else if mode == "generate-policy-review" || mode == "generate-authority-review" {
        let pin = Sha256Digest::from_hex(&std::env::var("FIXTURE_CONFORMANCE_SHA256")?)?;
        ensure!(
            pin != Sha256Digest::from_bytes([0; 32]),
            "missing conformance pin"
        );
        generate_read_fixture(FixtureMode::PolicyReview {
            conformance_report: pin,
            authority: mode == "generate-authority-review",
        })
    } else if mode == "generate-floor-denial" {
        generate_read_fixture(FixtureMode::FloorDenial)
    } else if mode == "generate-test-write" {
        let (output, repo, digest, client_image) = fixture_inputs()?;
        generate_offline_write(&output, repo, digest, client_image)
    } else if mode == "issue" {
        issue_workload_identities()
    } else {
        anyhow::bail!(
            "use generate, generate-authority, generate-floor-denial, generate-policy-review or generate-authority-review for reads, generate-test-write for offline fixtures or issue for observed Pod identities"
        )
    }
}

#[test]
fn audit_reader_has_only_the_read_rehearsal_grant() -> Result<()> {
    let directory = tempfile::tempdir()?;
    fs::create_dir_all(directory.path().join("inputs/secrets"))?;
    let fixture = Fixture::new(directory.path());
    let replica = spiffe("tatarus-system", "wal-0");
    for (mode, deployment) in [
        (FixtureMode::Read, "local-drill"),
        (FixtureMode::AuthorityRefusals, "local-drill"),
        (
            FixtureMode::PolicyReview {
                conformance_report: sha256(b"test report"),
                authority: true,
            },
            "local-drill",
        ),
        (FixtureMode::FloorDenial, "local-drill"),
        (FixtureMode::OfflineWrite, "offline-test-write"),
    ] {
        let signed = signed_access(&fixture, deployment, mode)?;
        let access = tatarus_wal::SignedAccess::load(&signed, &fixture.roots, now())?;
        assert!(!access.replicas().contains(&auditor()));
        let guard = VersionGuard::open(&directory.path().join("versions"))?;
        let grants = access.accept_for(deployment, &replica, &guard)?;
        assert_eq!(
            grants.may_read(&auditor()),
            mode != FixtureMode::OfflineWrite
        );
        assert_eq!(
            grants.may_write_kind(&engine(), StatementKind::TaskGrant),
            mode == FixtureMode::OfflineWrite
        );
        assert!(!grants.is_writer(&auditor()));
        assert!(!grants.may_read(&agent()));
        assert!(!grants.may_read(&engine()));
        assert!(grants.may_read(&token_service_id()));
    }
    Ok(())
}

#[test]
fn only_the_policy_review_states_a_revocation_check_that_the_connector_lacks() -> Result<()> {
    use tatarus_core::{RouteId, ToolName};
    use tatarus_registry::AssuranceDeny;
    let directory = tempfile::tempdir()?;
    fs::create_dir_all(directory.path().join("inputs/secrets"))?;
    let fixture = Fixture::new(directory.path());
    let review = FixtureMode::PolicyReview {
        conformance_report: sha256(b"test report"),
        authority: false,
    };
    let registry_file = |mode| -> Result<RegistryFile> {
        Ok(Fixture::registry_file(
            "records.invalid:8443".to_owned(),
            ImageRepository::parse("registry.invalid/connector")?,
            sha256(b"test service"),
            mode,
        ))
    };
    let load = |file: &RegistryFile| -> Result<Registry> {
        let versions = tempfile::tempdir_in(directory.path())?;
        let guard = VersionGuard::open(&versions.path().join("guard"))?;
        let signed = fixture.signed_registry(file);
        Ok(Registry::load(&signed, &fixture.roots, &guard, now())?)
    };
    let backend = BackendName::parse(CONNECTOR_NAME)?;
    for mode in [
        FixtureMode::Read,
        FixtureMode::AuthorityRefusals,
        FixtureMode::FloorDenial,
        FixtureMode::OfflineWrite,
        review,
    ] {
        let registry = load(&registry_file(mode)?)?;
        let stated = registry
            .backend_by_name(&backend)
            .context("connector")?
            .revocation_check();
        assert_eq!(
            stated.is_ordered(),
            matches!(mode, FixtureMode::PolicyReview { .. })
        );
    }

    // Why the review still states it. Without it the Registry refuses the
    // annotation before Cedar reads it, so the review's floor control is gone.
    let route = RouteId::parse(ROUTE)?;
    let annotate = ToolName::parse("annotate_record")?;
    let mut file = registry_file(review)?;
    assert_eq!(
        load(&file)?.assure_tool_call(&route, &annotate, now()),
        Ok(())
    );
    file.backends = file
        .backends
        .into_iter()
        .map(|entry| entry.with_revocation_check(RevocationCheck::NotOrdered))
        .collect();
    assert_eq!(
        load(&file)?.assure_tool_call(&route, &annotate, now()),
        Err(AssuranceDeny::RevocationNotOrdered)
    );
    Ok(())
}

#[test]
fn hosted_desk_preflight_keeps_the_commissioned_route_read_only() -> Result<()> {
    for mode in [FixtureMode::Read, FixtureMode::AuthorityRefusals] {
        preflight_read_mode(mode, false)?;
    }
    Ok(())
}

#[test]
fn policy_review_with_and_without_the_desk_keeps_the_catalog_read_only() -> Result<()> {
    for authority in [false, true] {
        preflight_read_mode(
            FixtureMode::PolicyReview {
                conformance_report: sha256(b"test report"),
                authority,
            },
            true,
        )?;
    }
    Ok(())
}

#[cfg(test)]
fn preflight_read_mode(mode: FixtureMode, review: bool) -> Result<()> {
    use std::num::NonZeroU16;
    use tatarus_tokend::config::Config;
    let directory = tempfile::tempdir()?;
    let output = directory.path();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(output.join("private"))?;
    read_inputs(
        output,
        "r1a",
        "commissioned-read",
        ImageRepository::parse("registry.invalid/connector")?,
        sha256(b"test service"),
        sha256(b"test client"),
        mode,
    )?;
    let hosted = mode.hosted_desk();
    assert_eq!(output.join("publication-keys").try_exists()?, review);
    let config = output.join("inputs/configs/tokend");
    let master = output.join("inputs/secrets/tokend-approval-code-master/code-master.key");
    let registry_bytes = fs::read(output.join("inputs/configs/processor/registry.json"))?;
    assert_eq!(master.try_exists()?, hosted);
    assert_eq!(config.join("registry.json").try_exists()?, hosted);
    if hosted {
        assert_eq!(registry_bytes, fs::read(config.join("registry.json"))?);
        assert_eq!(master.metadata()?.len(), 32);
        assert_eq!(master.metadata()?.permissions().mode() & 0o777, 0o600);
    }
    let roots = TrustRoots::load(
        &fs::read(config.join("trust-roots.json"))?,
        &Sha256Digest::from_hex(fs::read_to_string(output.join("trust-root-sha256.txt"))?.trim())?,
    )?;
    let guard = VersionGuard::open(&output.join("versions"))?;
    let registry = Registry::load(&registry_bytes, &roots, &guard, now())?;
    assert_eq!(registry.has_active_approver(), hosted);
    let backend = BackendName::parse(CONNECTOR_NAME)?;
    assert_eq!(
        registry
            .tools_in_scope(&backend, &scope("records:read"))
            .len(),
        1
    );
    assert_eq!(
        registry
            .tools_in_scope(&backend, &scope("records:write"))
            .len(),
        usize::from(review)
    );
    let grant = &registry
        .agent_by_spiffe_id(&agent())
        .context("agent")?
        .grants;
    assert_eq!(grant.len(), 1);
    let mut scopes = vec![scope("records:read")];
    if review {
        scopes.push(scope("records:write"));
    }
    assert_eq!(grant.first().context("agent grant")?.scopes, scopes);
    let catalog = SignedEntryCatalog::load_from_bytes(
        &fs::read(config.join("catalog.json"))?,
        &roots,
        2,
        now(),
    )?;
    assert_eq!(catalog.backends().count(), 1);
    assert_eq!(
        catalog
            .backends()
            .next()
            .context("connector")?
            .supported_scopes,
        BTreeSet::from([scope("records:read")])
    );

    assert_eq!(
        catalog
            .agents()
            .next()
            .context("catalog agent")?
            .allowed_targets
            .get(&backend),
        Some(&BTreeSet::from([scope("records:read")]))
    );
    // Mirror the chart's staged paths in the private directory and ask
    // tokend itself to validate the configuration, including the Desk.
    let stage = output.to_str().context("test directory")?;
    let local = fs::read_to_string(config.join("tokend.json"))?
        .replace(
            "/run/tatarus/config/",
            &format!("{stage}/inputs/configs/tokend/"),
        )
        .replace(
            "/run/tatarus/identity/",
            &format!("{stage}/inputs/secrets/tokend/"),
        )
        .replace(
            "/run/tatarus/keystore",
            &format!("{stage}/inputs/secrets/tokend-keystore"),
        )
        .replace(
            "/run/tatarus/approval/",
            &format!("{stage}/inputs/secrets/tokend-approval-code-master/"),
        )
        .replace("/var/lib/tatarus/private", &format!("{stage}/private"));
    let settings: serde_json::Value = serde_json::from_str(&local)?;
    assert_eq!(
        settings.get("test_environment_delegation_check"),
        review.then_some(&json!(true))
    );
    let path = output.join("preflight.json");
    write(&path, local.as_bytes());
    let service = Config::load(&path)?;
    let token = NonZeroU16::new(8443).unwrap();
    let desk = NonZeroU16::new(8444);
    service.check_listener_ports(token, if hosted { desk } else { None })?;
    assert!(
        service
            .check_listener_ports(token, if hosted { None } else { desk })
            .is_err()
    );
    assert_eq!(service.check()?.node_subject(), &token_service_id());
    Ok(())
}

#[test]
fn offline_material_has_private_keys_and_no_deployable_inputs() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let output = directory.path();
    let private = output.join("private");
    fs::DirBuilder::new().mode(0o700).create(&private)?;
    generate_offline_write(
        output,
        ImageRepository::parse("registry.invalid/connector")?,
        sha256(b"test service"),
        sha256(b"test client"),
    )?;
    assert!(!output.join("inputs").exists());
    assert!(!output.join("identities").exists());
    assert_eq!(private.read_dir()?.count(), 1);
    let label: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("write-custody.json"))?)?;
    assert_eq!(label["human_approval"], false);
    let mut pins = BTreeSet::new();
    for name in ["workflow", "entitlement", "sender"] {
        let path = private.join(format!("annotation-task-keys/{name}.key"));
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        let key =
            SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &Zeroizing::new(fs::read(path)?))?;
        let pin = fs::read(output.join(format!("annotation-task-pins/{name}.der")))?;
        assert_eq!(key.public_key().to_spki_der(), pin);
        assert!(pins.insert(pin));
    }
    Ok(())
}
