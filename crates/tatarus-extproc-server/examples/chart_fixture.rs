//! Disposable test trust for exercising the packaged services and Helm chart.
//!
//! No fixture key is checked in. Export is opt-in, private and exclusive. The
//! identities assert synthetic pod IDs; this is not a SPIRE enrollment test,
//! a human approval, a production key ceremony or release qualification.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::deployment::{
    World, agent, catalog_document, connector, domain, edge, issuer, token_service_id,
};
use common::{DOMAIN, engine, spiffe};
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{BackendName, Clock, PodUid, SpiffeId, Subject, SystemClock, UnixMillis};
use tatarus_crypto::{
    PublicKey, RootKeyClass, SignatureAlgorithm, Signer, SigningKey, random::random_array, sha256,
};
use tatarus_devpki::DevCa;
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_token_api::wire::{ConfirmationBody, RootBody};
use tatarus_token_service::sign_minimal_entry_catalog;
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, Role, TrustRoots, TrustRootsDocument,
    WorkingKeyClass, issue_key_certificate, issue_node_certificate, payload_type, sign_statement,
    verify_node_chain,
};
use tatarus_wal::{SignedAccess, StatementKind, WalAccess, sign_access_document};

const NOTICE: &str = "DISPOSABLE TEST TRUST ONLY: generated development CA, software evaluation keys, synthetic pod identities and automated fixture signers. No production authority or Release 1a qualification.";
const POD: &str = "pod-disposable-release-1a-fixture";
const CLUSTER: &str = "release-1a-disposable";
const DEPLOYMENT: &str = "release-1a-disposable";

fn directory(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn document(path: &Path, value: &impl serde::Serialize) {
    write(path, &canonical_bytes_of(value).unwrap());
}

fn identity(directory: &Path, ca: &DevCa, subject: &SpiffeId) -> tatarus_core::Sha256Digest {
    let issued = ca
        .issue_workload(
            subject,
            Some(&PodUid::parse(POD).unwrap()),
            Duration::from_secs(3600),
            SystemClock.now(),
        )
        .unwrap();
    write(
        &directory.join("certificate-chain.pem"),
        issued.cert_chain_pem().as_bytes(),
    );
    write(
        &directory.join("private-key.pem"),
        issued.private_key_pem().as_bytes(),
    );
    write(
        &directory.join("trust-bundle.pem"),
        ca.bundle_pem().as_bytes(),
    );
    sha256(issued.certificate_der())
}

// Fresh fixture roots are in force only from export time. Never reuse the
// fixed-clock test helper's backdated certificate chain for live services.
fn node_chain(world: &World, subject: &SpiffeId, key: PublicKey, now: UnixMillis) -> NodeChain {
    let enrollment = spiffe("tatarus-system", "enrolment");
    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let until = now.plus(Duration::from_secs(3600));
    let certificate = issue_key_certificate(
        world.km.as_ref(),
        RootKeyClass::Enrolment,
        &enrollment,
        CertificateRequest {
            class: WorkingKeyClass::EnrolmentSigning,
            key: signer.public_key(),
            subject: enrollment.clone(),
            pod_uid: None,
            issued_at: now,
            not_before: now,
            not_after: until,
        },
    )
    .unwrap();
    let chain = issue_node_certificate(
        &signer,
        &certificate,
        NodeCertificateRequest {
            key: key.clone(),
            subject: subject.clone(),
            pod_uid: Some(PodUid::parse(POD).unwrap()),
            issued_at: now,
            not_before: now,
            not_after: until,
        },
    )
    .unwrap();
    let verified = verify_node_chain(&chain, &world.roots, now).unwrap();
    assert_eq!(verified.public_key(), &key);
    chain
}

fn identity_config(component: &str) -> Value {
    let base = format!("/etc/tatarusgate/{component}");
    json!({"certificate_chain":format!("{base}/certificate-chain.pem"),
           "private_key":format!("{base}/private-key.pem"),
           "trust_bundle":format!("{base}/trust-bundle.pem")})
}

fn export(root: &Path, release: &str, namespace: &str) {
    assert!(
        !root.exists() && !root.is_symlink(),
        "fixture output must not exist"
    );
    for name in [release, namespace] {
        assert!(
            !name.is_empty()
                && name.len() <= 40
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
        assert!(!name.starts_with('-') && !name.ends_with('-'));
    }
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let parent = root.parent().unwrap().canonicalize().unwrap();
    assert!(
        !parent.starts_with(&repository),
        "private test authority must stay outside the source checkout"
    );
    directory(root);
    write(&root.join("TEST-TRUST-NOTICE.txt"), NOTICE.as_bytes());
    let now = SystemClock.now();
    let mut world = World::new_at(now);
    world.annotation = true;
    world.connector_address = format!("{release}-connector.{namespace}.svc.cluster.local:8443");
    // The extra role exists only in this explicitly disposable test root set.
    let mut roots: TrustRootsDocument = serde_json::from_slice(&world.roots_bytes).unwrap();
    for signer in &mut roots.signers {
        signer.roles.insert(Role::PlatformAdmin);
    }
    world.roots_bytes = canonical_bytes_of(&roots).unwrap();
    world.roots = TrustRoots::load(&world.roots_bytes, &sha256(&world.roots_bytes)).unwrap();
    let roots_digest = sha256(&world.roots_bytes);
    let ca = DevCa::generate(&domain()).unwrap();
    let signers: [&dyn Signer; 2] = [&world.reviewer_a, &world.reviewer_b];
    let mut catalog_doc = catalog_document();
    catalog_doc.forwarding_gateways = BTreeSet::from([spiffe("gateway", "sender")]);
    let catalog = sign_minimal_entry_catalog(&catalog_doc, &world.roots, &signers, 2, now).unwrap();
    let registry = world.registry_file_at(1);
    let policy = world.policy_bundle(&world.schema_of(&registry), 1);
    let certificates =
        canonical_bytes_of(world.token_service.published_working_certificates()).unwrap();
    let entry_seed = random_array::<32>().unwrap();
    let freshness_seed = random_array::<32>().unwrap();
    let entry = signing_key_from_seed(&entry_seed).unwrap().public_key();
    let freshness = signing_key_from_seed(&freshness_seed).unwrap().public_key();
    let revocation = spiffe("tatarus-system", "revocation");
    let wal_ids: BTreeSet<_> = (0..3)
        .map(|i| spiffe("tatarus-system", &format!("wal-{i}")))
        .collect();
    let access = WalAccess::new()
        .allow_writer(
            engine(),
            [
                StatementKind::TaskGrant,
                StatementKind::DispatchIntent,
                StatementKind::DispatchOutcome,
            ],
        )
        .allow_writer(
            token_service_id(),
            [StatementKind::MintRecord, StatementKind::ApprovalUse],
        )
        .allow_reader(token_service_id())
        .allow_reader(engine());
    let signed_access = sign_access_document(1, DEPLOYMENT, &wal_ids, &access, &signers).unwrap();
    let verified_access = SignedAccess::load(&signed_access, &world.roots, now).unwrap();
    let mut secrets = Vec::new();
    for (component, subject) in [
        ("gateway".to_owned(), engine()),
        ("envoy".to_owned(), common::envoy::envoy()),
        ("connector".to_owned(), connector()),
        ("tokend".to_owned(), token_service_id()),
        ("revocation".to_owned(), revocation.clone()),
        ("edge".to_owned(), edge()),
        ("agent".to_owned(), agent()),
    ]
    .into_iter()
    .chain((0..3).map(|i| {
        (
            format!("wal-{i}"),
            spiffe("tatarus-system", &format!("wal-{i}")),
        )
    })) {
        let folder = root.join(&component);
        directory(&folder);
        let thumbprint = identity(&folder, &ca, &subject);
        if !["envoy", "agent", "edge"].contains(&component.as_str()) {
            write(&folder.join("trust-roots.json"), &world.roots_bytes);
        }
        match component.as_str() {
            "gateway" => {
                write(
                    &folder.join("registry.dsse"),
                    &world.signed_registry(&registry),
                );
                document(&folder.join("policy.dsse"), &policy);
                write(&folder.join("working-certificates.json"), &certificates);
                write(&folder.join("revocation-entry.pub"), entry.as_bytes());
                write(
                    &folder.join("revocation-freshness.pub"),
                    freshness.as_bytes(),
                );
                let seed = random_array::<32>().unwrap();
                let key = signing_key_from_seed(&seed).unwrap();
                write(&folder.join("node.key"), &seed);
                document(
                    &folder.join("node-chain.json"),
                    &node_chain(&world, &subject, key.public_key(), now),
                );
            }
            "connector" => {
                write(&folder.join("entry-catalog.dsse"), &catalog);
                write(&folder.join("working-certificates.json"), &certificates);
                document(
                    &folder.join("decision-versions.json"),
                    &json!({"registry_version":1,"policy_bundle_versions":{"platform":1,"finance":1}}),
                );
            }
            "tokend" => {
                write(&folder.join("entry-catalog.dsse"), &catalog);
                write(&folder.join("revocation-entry.pub"), entry.as_bytes());
                write(
                    &folder.join("revocation-freshness.pub"),
                    freshness.as_bytes(),
                );
                let seed = random_array::<32>().unwrap();
                let key = signing_key_from_seed(&seed).unwrap();
                write(&folder.join("node.key"), &key.to_pkcs8().unwrap());
                document(
                    &folder.join("node-chain.json"),
                    &node_chain(&world, &subject, key.public_key(), now),
                );
                let peers: Vec<_> = (0..3).map(|i| json!({"host":format!("{release}-wal-{i}"),"port":7000,"identity":spiffe("tatarus-system", &format!("wal-{i}"))})).collect();
                document(
                    &folder.join("config.json"),
                    &json!({
                        "bind":"0.0.0.0:8443", "identity":identity_config("tokend"),
                        "trust_roots":"/etc/tatarusgate/tokend/trust-roots.json", "trust_roots_sha256":roots_digest,
                        "issuer":issuer(), "entry_catalog":"/etc/tatarusgate/tokend/entry-catalog.dsse", "entry_catalog_reviewers":2,
                        "key_store":"/etc/tatarusgate/tokend/key-store", "state_dir":"/var/lib/tatarusgate/tokend/state",
                        "replay":"single_replica_memory", "request_timeout_ms":2000,
                        "receipt_wal":{"replicas":peers,"quorum":2,"node_key":"/etc/tatarusgate/tokend/node.key","node_chain":"/etc/tatarusgate/tokend/node-chain.json","deadline_ms":1000},
                        "revocation":{"host":format!("{release}-revocation"),"port":7100,"authority":revocation,"cluster":CLUSTER,"entry_key":"/etc/tatarusgate/tokend/revocation-entry.pub","freshness_key":"/etc/tatarusgate/tokend/revocation-freshness.pub"},
                        "intent_feed":{"replica":peers[0],"all_replicas":true,"grants":[{"workload":engine(),"kinds":["task_grant","dispatch_intent","dispatch_outcome"]},{"workload":token_service_id(),"kinds":["mint_record","approval_use"]}],"poll_ms":100}
                    }),
                );
            }
            "revocation" => {
                write(&folder.join("entry.key"), &entry_seed);
                write(&folder.join("freshness.key"), &freshness_seed);
                let payload = canonical_bytes_of(&json!({"cluster":CLUSTER,"version":1,"authority":revocation,"readers":[engine(),token_service_id()]})).unwrap();
                document(
                    &folder.join("reader-policy.dsse"),
                    &sign_statement(payload_type::REVOCATION_READERS, &payload, &signers).unwrap(),
                );
                document(
                    &folder.join("config.json"),
                    &json!({"bind":"0.0.0.0:7100","identity":identity_config("revocation"),"trust_roots":"/etc/tatarusgate/revocation/trust-roots.json","trust_roots_sha256":roots_digest,"reader_policy":"/etc/tatarusgate/revocation/reader-policy.dsse"}),
                );
            }
            "agent" => {
                document(
                    &folder.join("root-request.json"),
                    &RootBody {
                        client_id: "edge-web".to_owned(),
                        sub: Subject::Service(spiffe("finance", "scheduler")),
                        session_started_at: None,
                        session_ends_at: Some(now.plus(Duration::from_secs(3600))),
                        entry_agent: BackendName::parse(common::deployment::AGENT_NAME).unwrap(),
                        agent_pod_uid: PodUid::parse(POD).unwrap(),
                        agent_cnf: ConfirmationBody::X5tS256(thumbprint),
                        audience: BackendName::parse(common::deployment::AGENT_NAME).unwrap(),
                        tool: None,
                        scope: BTreeSet::from([common::deployment::scope(
                            common::deployment::SELF_SCOPE,
                        )]),
                        requested_hops: Some(2),
                        requested_tree_ttl_secs: None,
                        high_assurance: false,
                        advisory_label: None,
                        session: None,
                    },
                );
            }
            name if name.starts_with("wal-") => {
                write(&folder.join("access.dsse"), &signed_access);
                document(
                    &folder.join("config.json"),
                    &json!({"bind":"0.0.0.0:7000","deployment":DEPLOYMENT,"identity":identity_config(name),"trust_roots":format!("/etc/tatarusgate/{name}/trust-roots.json"),"trust_roots_sha256":roots_digest,"access":format!("/etc/tatarusgate/{name}/access.dsse"),"log_dir":format!("/var/lib/tatarusgate/{name}/log"),"state_dir":format!("/var/lib/tatarusgate/{name}/state"),"require_pod_uid":true}),
                );
            }
            _ => {}
        }
        if !["agent", "edge"].contains(&component.as_str()) {
            secrets.push(
                json!({"name":format!("{release}-{component}-fixture"),"directory":component}),
            );
        }
    }
    let sender_dir = root.join("sender");
    directory(&sender_dir);
    identity(&sender_dir, &ca, &spiffe("gateway", "sender"));
    secrets.push(json!({"name":format!("{release}-sender-fixture"),"directory":"sender"}));
    let key_store = root.join("key-store");
    directory(&key_store);
    for entry in fs::read_dir(world.km.dir()).unwrap() {
        let entry = entry.unwrap();
        assert!(entry.file_type().unwrap().is_file());
        write(
            &key_store.join(entry.file_name()),
            &fs::read(entry.path()).unwrap(),
        );
    }
    secrets.push(json!({"name":format!("{release}-keys-fixture"),"directory":"key-store"}));
    for (folder, key, bytes) in [
        (
            "credential",
            "credential",
            sha256(&random_array::<32>().unwrap()).to_hex().into_bytes(),
        ),
        (
            "seed",
            "records.json",
            br#"[{"id":"record-1","body":"Disposable engineering record","notes":[]}]"#.to_vec(),
        ),
    ] {
        let path = root.join(folder);
        directory(&path);
        write(&path.join(key), &bytes);
        secrets.push(json!({"name":format!("{release}-{folder}-fixture"),"directory":folder}));
    }
    document(
        &root.join("fixture.json"),
        &json!({"schema":"tatarusgate/disposable-chart-fixture/v1","status":"test-trust-unqualified","notice":NOTICE,"release":release,"namespace":namespace,"created_at":now,"expires_at":now.plus(Duration::from_secs(3600)),"synthetic_pod_uid":POD,"secrets":secrets,"trust_roots_sha256":roots_digest}),
    );
    document(
        &root.join("values.json"),
        &json!({
            "trust":{"domain":DOMAIN,"rootsSha256":roots_digest.to_hex(),"issuer":issuer(),"tokenService":token_service_id(),"gateway":engine(),"envoy":common::envoy::envoy(),"sender":spiffe("gateway", "sender"),"connector":connector(),"revocation":revocation,"cluster":CLUSTER},
            "gateway":{"evaluationAdapters":true,"existingSecret":format!("{release}-gateway-fixture"),"envoyIdentitySecret":format!("{release}-envoy-fixture"),"senderIdentitySecret":format!("{release}-sender-fixture"),"route":common::deployment::ROUTE,"agentIdentities":[agent()]},
            "connector":{"existingSecret":format!("{release}-connector-fixture"),"backendCredentialSecret":format!("{release}-credential-fixture"),"backendSeedSecret":format!("{release}-seed-fixture"),"resource":common::deployment::CONNECTOR_RESOURCE},
            "tokend":{"existingSecret":format!("{release}-tokend-fixture"),"keyStoreSecret":format!("{release}-keys-fixture")},
            "revocation":{"existingSecret":format!("{release}-revocation-fixture")},
            "wal":{"accessVersion":verified_access.version().to_string(),"accessSha256":verified_access.digest().to_hex(),"replicas":(0..3).map(|i|json!({"name":format!("wal-{i}"),"existingSecret":format!("{release}-wal-{i}-fixture"),"identity":spiffe("tatarus-system",&format!("wal-{i}"))})).collect::<Vec<_>>()},
            "network":{"agentNamespace":format!("{namespace}-agents")},
            "persistence":{"accessMode":"ReadWriteOnce","size":"256Mi"}
        }),
    );
}

#[test]
fn generated_chart_inputs_are_current_private_and_exclusive() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("fixture");
    export(&root, "tg", "tg-disposable");
    let record: Value =
        serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
    assert_eq!(record["status"], "test-trust-unqualified");
    for secret in record["secrets"].as_array().unwrap() {
        let folder = root.join(secret["directory"].as_str().unwrap());
        for entry in fs::read_dir(folder).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    let roots_bytes = fs::read(root.join("gateway/trust-roots.json")).unwrap();
    let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();
    for component in ["gateway", "tokend"] {
        let chain: NodeChain = serde_json::from_slice(
            &fs::read(root.join(component).join("node-chain.json")).unwrap(),
        )
        .unwrap();
        let verified = verify_node_chain(&chain, &roots, SystemClock.now()).unwrap();
        assert_eq!(verified.pod_uid(), Some(&PodUid::parse(POD).unwrap()));
    }
    let values: Value =
        serde_json::from_slice(&fs::read(root.join("values.json")).unwrap()).unwrap();
    assert_eq!(values["gateway"]["evaluationAdapters"], true);
    for index in 0..3 {
        let envelope = fs::read(root.join(format!("wal-{index}/access.dsse"))).unwrap();
        let access = SignedAccess::load(&envelope, &roots, SystemClock.now()).unwrap();
        assert_eq!(values["wal"]["accessVersion"], access.version().to_string());
        assert_eq!(values["wal"]["accessSha256"], access.digest().to_hex());
    }
    let catalog = fs::read(root.join("tokend/entry-catalog.dsse")).unwrap();
    let loaded = tatarus_token_service::SignedEntryCatalog::load_from_bytes(
        &catalog,
        &roots,
        2,
        SystemClock.now(),
    )
    .unwrap();
    assert!(loaded.is_forwarding_gateway(&spiffe("gateway", "sender")));
    assert!(!loaded.is_forwarding_gateway(&engine()));
    let paths = |component: &str| tatarus_net::IdentityPaths {
        certificate_chain: root.join(component).join("certificate-chain.pem"),
        private_key: root.join(component).join("private-key.pem"),
        trust_bundle: root.join(component).join("trust-bundle.pem"),
    };
    let (listener, sender) = tatarus_net::IdentitySource::from_files_separated(
        paths("gateway"),
        paths("sender"),
        std::sync::Arc::new(SystemClock),
    )
    .unwrap();
    assert_eq!(listener.current().spiffe_id(), &engine());
    assert_eq!(sender.current().spiffe_id(), &spiffe("gateway", "sender"));
    for identity in [listener, sender] {
        assert_eq!(
            identity.current().pod_uid(),
            Some(&PodUid::parse(POD).unwrap())
        );
    }
    let seed: Value =
        serde_json::from_slice(&fs::read(root.join("seed/records.json")).unwrap()).unwrap();
    assert_eq!(seed[0]["id"], "record-1");
}

#[test]
fn existing_fixture_authority_is_never_replaced() {
    let temporary = tempfile::tempdir().unwrap();
    let marker = temporary.path().join("existing-key");
    write(&marker, b"retained authority");
    assert!(
        std::panic::catch_unwind(|| export(temporary.path(), "r1a", "tatarus-system")).is_err()
    );
    assert_eq!(fs::read(marker).unwrap(), b"retained authority");
}

#[derive(clap::Parser)]
enum Operation {
    /// Create opt-in, ephemeral test authority in a new private directory.
    Export,
    /// Check a configured disposable deployment through two loopback forwards.
    Probe,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    // Helpers are real commands so a filtered or empty libtest cannot stand
    // in for a successful export or probe.
    match <Operation as clap::Parser>::parse() {
        Operation::Export => {
            export_disposable_chart_fixture();
            writeln!(std::io::stdout(), "fixture-export-ok")?;
        }
        Operation::Probe => {
            probe_disposable_chart_route().await;
            writeln!(std::io::stdout(), "fixture-probe-ok")?;
        }
    }
    Ok(())
}

fn export_disposable_chart_fixture() {
    assert_eq!(
        std::env::var("TATARUS_RELEASE_1A_TEST_TRUST").as_deref(),
        Ok("disposable-only")
    );
    let root = PathBuf::from(
        std::env::var_os("TATARUS_RELEASE_1A_FIXTURE_DIR").expect("fixture directory"),
    );
    assert!(root.is_absolute(), "fixture directory must be absolute");
    let release = std::env::var("TATARUS_RELEASE_1A_RELEASE").unwrap_or_else(|_| "r1a".to_owned());
    let namespace = std::env::var("TATARUS_RELEASE_1A_NAMESPACE")
        .unwrap_or_else(|_| "tatarus-system".to_owned());
    export(&root, &release, &namespace);
}

fn fixture_root() -> PathBuf {
    assert_eq!(
        std::env::var("TATARUS_RELEASE_1A_TEST_TRUST").as_deref(),
        Ok("disposable-only")
    );
    let root = PathBuf::from(
        std::env::var_os("TATARUS_RELEASE_1A_FIXTURE_DIR").expect("fixture directory"),
    );
    let record: Value =
        serde_json::from_slice(&fs::read(root.join("fixture.json")).unwrap()).unwrap();
    assert_eq!(record["status"], "test-trust-unqualified");
    root
}

fn client(root: &Path, component: &str) -> tatarus_net::Client {
    let path = root.join(component);
    let identity = tatarus_net::WorkloadIdentity::from_pem(
        &fs::read(path.join("certificate-chain.pem")).unwrap(),
        &fs::read(path.join("private-key.pem")).unwrap(),
        &fs::read(path.join("trust-bundle.pem")).unwrap(),
    )
    .unwrap();
    tatarus_net::Client::new(tatarus_net::IdentitySource::fixed(
        identity,
        std::sync::Arc::new(SystemClock),
    ))
}

fn destination(variable: &str, identity: SpiffeId) -> tatarus_net::Destination {
    let address: std::net::SocketAddr = std::env::var(variable)
        .expect("explicit forwarded endpoint")
        .parse()
        .unwrap();
    assert!(
        address.ip().is_loopback(),
        "probe endpoints must be explicit loopback forwards"
    );
    tatarus_net::Destination {
        address: tatarus_net::Address::new(&address.ip().to_string(), address.port()).unwrap(),
        expected: tatarus_net::ExpectedServer::Exact(identity),
    }
}

async fn body(response: http::Response<hyper::body::Incoming>) -> Vec<u8> {
    tatarus_net::body::read_limited_within(
        response.into_body(),
        1024 * 1024,
        tokio::time::Instant::now()
            .checked_add(Duration::from_secs(10))
            .unwrap(),
    )
    .await
    .unwrap()
    .to_vec()
}

async fn probe_disposable_chart_route() {
    use bytes::Bytes;
    use http_body_util::Full;
    use tatarus_token_api::wire::{ROOT_PATH, TokenResponse};
    let root = fixture_root();
    let tokens = destination("TATARUS_RELEASE_1A_TOKEN_ADDRESS", token_service_id());
    let gateway = destination("TATARUS_RELEASE_1A_GATEWAY_ADDRESS", common::envoy::envoy());
    let health = tatarus_token_api::TokenServiceClient::new(
        client(&root, "edge"),
        tokens.address.clone(),
        token_service_id(),
    );
    let health_deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(30))
        .unwrap();
    loop {
        if let Ok(state) = health
            .health(
                tokio::time::Instant::now()
                    .checked_add(Duration::from_secs(2))
                    .unwrap(),
            )
            .await
            && state.revocation_current
            && state.working_key_valid_secs >= 3600
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < health_deadline,
            "authenticated Token Service health did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let root_body: RootBody =
        serde_json::from_slice(&fs::read(root.join("agent/root-request.json")).unwrap()).unwrap();
    let edge_client = client(&root, "edge");
    let root_bytes = canonical_bytes_of(&root_body).unwrap();
    let mint_root = || async {
        let response = edge_client
            .send(
                &tokens,
                http::Request::post(ROOT_PATH)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(root_bytes.clone())))
                    .unwrap(),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            http::StatusCode::OK,
            "root mint refused; inspect service refusal logs"
        );
        let minted: TokenResponse = serde_json::from_slice(&body(response).await).unwrap();
        assert_eq!(minted.audience.as_str(), common::deployment::AGENT_RESOURCE);
        assert_eq!(minted.cnf, root_body.agent_cnf);
        assert_eq!(minted.scope, common::deployment::SELF_SCOPE);
        assert!((1..=60).contains(&minted.expires_in));
        minted
    };
    let mut minted = mint_root().await;
    let agent = client(&root, "agent");
    // `session` is absent only on `initialize`, as a client sends it.
    let request = |payload: Vec<u8>, token: Option<&str>, session: Option<&str>| {
        let mut request = http::Request::post(common::deployment::CONNECTOR_RESOURCE)
            .header("content-type", "application/json");
        if let Some(session) = session {
            request = request
                .header("mcp-protocol-version", common::deployment::PROTOCOL)
                .header("mcp-session-id", session);
        }
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.body(Full::new(Bytes::from(payload))).unwrap()
    };
    let read = common::deployment::tools_call(common::deployment::READ_TOOL, "record-1", 1);
    let denied = agent
        .send(
            &gateway,
            request(read.clone(), None, None),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(
        denied.status().is_client_error(),
        "missing authorization was not denied"
    );
    let missing_authority_status = denied.status().as_u16();
    let read_deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(15))
        .unwrap();
    let mut read_attempts = 0_u32;
    let mut read_readiness_refusals = Vec::new();
    let mut session: Option<String> = None;
    let response = loop {
        let payload = if session.is_some() {
            read_attempts = read_attempts.saturating_add(1);
            read.clone()
        } else {
            common::deployment::initialize_body(0)
        };
        let response = agent
            .send(
                &gateway,
                request(
                    payload,
                    Some(minted.access_token.as_str()),
                    session.as_deref(),
                ),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        if response.status() == http::StatusCode::OK {
            if session.is_some() {
                break response;
            }
            let issued = response.headers()["mcp-session-id"].to_str().unwrap();
            session = Some(issued.to_owned());
            drop(body(response).await);
            continue;
        }
        let status = response.status();
        let refusal_body = body(response).await;
        read_readiness_refusals.push(status.as_u16());
        assert!(
            matches!(
                status,
                http::StatusCode::UNAUTHORIZED
                    | http::StatusCode::FORBIDDEN
                    | http::StatusCode::SERVICE_UNAVAILABLE
            ) && tokio::time::Instant::now() < read_deadline,
            "read did not become ready (HTTP {}; refusals={read_readiness_refusals:?}; body={}); inspect service refusal logs",
            status.as_u16(),
            String::from_utf8_lossy(&refusal_body)
        );
        // Repeating an idempotent read observes consumer key refresh after a
        // restart. Mint a fresh root token for the next readiness attempt so
        // the behaviour monitor's per-tree identical-call bound is not tripped
        // by startup or key-refresh retries.
        tokio::time::sleep(Duration::from_millis(500)).await;
        minted = mint_root().await;
    };
    let returned = body(response).await;
    let value: Value = serde_json::from_slice(&returned).unwrap();
    assert!(value.get("error").is_none());
    assert_eq!(value["result"]["isError"], false);
    assert!(!value["result"]["content"].as_array().unwrap().is_empty());
    let seeded: Value =
        serde_json::from_slice(&fs::read(root.join("seed/records.json")).unwrap()).unwrap();
    assert_eq!(value["result"]["structuredContent"], seeded[0]);
    let write_request = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"annotate_record","arguments":{"record_id":"record-1","note":"Unapproved","idempotency_key":"fixture-unapproved"}}}"#.to_vec();
    let denied = agent
        .send(
            &gateway,
            request(
                write_request,
                Some(minted.access_token.as_str()),
                session.as_deref(),
            ),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(
        denied.status(),
        http::StatusCode::FORBIDDEN,
        "a syntactically valid, unapproved annotation was not forbidden"
    );
    let unapproved_write_status = denied.status().as_u16();
    let response = agent
        .send(
            &gateway,
            request(read, Some(minted.access_token.as_str()), session.as_deref()),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let after = body(response).await;
    assert_eq!(returned, after, "denied write changed the readable record");
    let result_name = std::env::var("TATARUS_RELEASE_1A_PROBE_RESULT")
        .unwrap_or_else(|_| "probe.json".to_owned());
    assert!(
        result_name.ends_with(".json")
            && result_name.len() < 80
            && result_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
            && !result_name.starts_with('.')
    );
    document(
        &root.join(result_name),
        &json!({
            "schema":"tatarusgate/disposable-chart-probe/v1", "status":"test-trust-unqualified",
            "observed_at":SystemClock.now(), "read_status":200, "read_attempts_until_ready":read_attempts,
            "read_readiness_refusals":read_readiness_refusals,
            "missing_authorization_status":missing_authority_status,
            "unapproved_write_status":unapproved_write_status,
            "read_response_sha256":sha256(&returned), "seeded_record_matched":true, "record_unchanged_after_refusal":true,
            "scope":"service deployment using chart inputs through authenticated loopback forwards",
        "qualified":false, "network_policy_isolation_measured":false, "approved_write_measured":false, "latency_measured":false, "sustained_revocation_measured":false
        }),
    );
}
