//! Prepare signed inputs for a disposable, read-only Helm or loopback exercise.
//!
//! Static fixture values and signatures are asserted like other integration-test fixtures.
//! Operator-supplied paths, image pins and Pod observations return descriptive errors.
//! `generate-local` binds test identities to the connector executable and client script
//! digests. Its local repository label does not identify a published container image.
#![allow(clippy::unwrap_used)]
#[path = "../tests/common/mod.rs"]
mod common;
#[path = "commission_fixture/local_wal.rs"]
mod local_wal;
use anyhow::{Context, Result, ensure};
use common::deployment::{
    AGENT_NAME, AGENT_RESOURCE, CONNECTOR_NAME, CONNECTOR_RESOURCE, FLOOR_POLICY, READ_TOOL, ROUTE,
    SELF_SCOPE, TEAM_POLICY, scope, tool,
};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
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
fn signed_catalog(
    client_image: Sha256Digest,
    roots: &TrustRoots,
    reviewers: [&SigningKey; 2],
) -> Vec<u8> {
    let finance = Namespace::parse("finance").unwrap();
    let scopes = BTreeSet::from([scope("records:read")]);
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
            high_impact_tools: BTreeSet::new(),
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
        .with_image(repository, image_digest)
        .with_review(ReviewPolicy::new(
            PersonId::parse("person:owner-1").unwrap(),
            review_due_at,
        ));
        backend.tools = vec![tool(READ_TOOL, "records:read", Effect::ReadOnly)];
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
            scopes: vec![scope("records:read")],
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

enum Deployment {
    Helm,
    Local,
}

struct ReadTarget {
    address: String,
    repository: ImageRepository,
    connector_digest: Sha256Digest,
    client_digest: Sha256Digest,
    service_bind: &'static str,
}

impl ReadTarget {
    fn helm(release: &str) -> Result<Self> {
        let namespace = std::env::var("FIXTURE_NAMESPACE").context("FIXTURE_NAMESPACE")?;
        ensure!(label(&namespace), "invalid Kubernetes namespace");
        let image = std::env::var("FIXTURE_SERVICE_IMAGE").context("FIXTURE_SERVICE_IMAGE")?;
        let (repo, digest) = image
            .split_once("@sha256:")
            .context("expected repository@sha256:digest")?;
        Ok(Self {
            address: format!("{release}-connector.{namespace}.svc.cluster.local:8443"),
            repository: ImageRepository::parse(repo)?,
            connector_digest: Sha256Digest::from_hex(digest)?,
            client_digest: Sha256Digest::from_hex(&std::env::var("FIXTURE_CLIENT_IMAGE_SHA256")?)?,
            service_bind: "0.0.0.0:8443",
        })
    }

    fn local(port: &str, connector: &str, client: &str) -> Result<Self> {
        let number = port.parse::<u16>().context("FIXTURE_CONNECTOR_PORT")?;
        ensure!(
            number != 0 && number.to_string() == port,
            "expected FIXTURE_CONNECTOR_PORT in 1..=65535 without a sign or leading zero"
        );
        Ok(Self {
            // Registry entries require a DNS name. The local runner binds the
            // connector and configures Envoy's upstream at 127.0.0.1 on this port.
            address: format!("localhost:{number}"),
            repository: ImageRepository::parse(
                "localhost/tatarusgate/local-fixture/connector-binary",
            )?,
            connector_digest: Sha256Digest::from_hex(connector)
                .context("FIXTURE_CONNECTOR_SHA256")?,
            client_digest: Sha256Digest::from_hex(client).context("FIXTURE_CLIENT_SHA256")?,
            service_bind: "127.0.0.1:8443",
        })
    }
}

fn generate_read_fixture(deployment: Deployment) -> Result<()> {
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
    ensure!(
        label(&release) && release.len() <= 53,
        "invalid release name"
    );
    let target = match deployment {
        Deployment::Helm => ReadTarget::helm(&release)?,
        Deployment::Local => ReadTarget::local(
            &std::env::var("FIXTURE_CONNECTOR_PORT").context("FIXTURE_CONNECTOR_PORT")?,
            &std::env::var("FIXTURE_CONNECTOR_SHA256").context("FIXTURE_CONNECTOR_SHA256")?,
            &std::env::var("FIXTURE_CLIENT_SHA256").context("FIXTURE_CLIENT_SHA256")?,
        )?,
    };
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
    let access = WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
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
            "bind": target.service_bind,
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
            "bind":target.service_bind, "deployment":cluster, "identity":identity,
            "trust_roots":"/run/tatarus/config/trust-roots.json", "trust_roots_sha256":pin,
            "access":"/run/tatarus/config/access.json",
            "log_dir":"/var/lib/tatarus/private/log", "state_dir":"/var/lib/tatarus/private/guard",
        });
        store(&role, "wal.json", &canonical_bytes_of(&config)?);
    }
    let catalog = signed_catalog(
        target.client_digest,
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
        "bind":target.service_bind, "identity":identity,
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
    let registry =
        Fixture::registry_file(target.address, target.repository, target.connector_digest);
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
    // Staging consumes only a completed identity generation.
    write(
        output.join("ca-sha256.txt"),
        format!("{}\n", sha256(ca.bundle_pem().as_bytes())).as_bytes(),
    );
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args
        .next()
        .context("use generate, generate-local, issue or verify-local-wal")?;
    ensure!(args.next().is_none(), "expected exactly one mode");
    if mode == "generate" {
        generate_read_fixture(Deployment::Helm)
    } else if mode == "generate-local" {
        generate_read_fixture(Deployment::Local)
    } else if mode == "issue" {
        issue_workload_identities()
    } else if mode == "verify-local-wal" {
        local_wal::run()
    } else {
        anyhow::bail!("use generate, generate-local, issue or verify-local-wal")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_target_uses_only_loopback_and_separate_artifact_pins() {
        let connector = sha256(b"connector").to_hex();
        let client = sha256(b"client").to_hex();
        let target = ReadTarget::local("65535", &connector, &client).unwrap();
        assert_eq!(target.service_bind, "127.0.0.1:8443");
        assert_eq!(target.address, "localhost:65535");
        assert_eq!(
            target.repository.as_str(),
            "localhost/tatarusgate/local-fixture/connector-binary"
        );
        assert_eq!(target.connector_digest.to_hex(), connector);
        assert_eq!(target.client_digest.to_hex(), client);
    }

    #[test]
    fn local_target_rejects_host_overrides_invalid_ports_and_malformed_pins() {
        let pin = sha256(b"test").to_hex();
        for bad in [
            "",
            "0",
            "65536",
            "+80",
            "080",
            "80 ",
            "example.test:80",
            "127.0.0.1:80",
        ] {
            assert!(ReadTarget::local(bad, &pin, &pin).is_err());
        }
        assert!(ReadTarget::local("1", "bad", &pin).is_err());
        assert!(ReadTarget::local("1", &pin, "bad").is_err());
    }
}
