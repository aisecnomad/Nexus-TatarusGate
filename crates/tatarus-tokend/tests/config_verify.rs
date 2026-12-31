//! The start-up checks of `tatarus-tokend`: what `check-config` and `serve` refuse before a socket
//! is opened. Each case is one way a deployment's files can be wrong or tampered with, and the
//! process must refuse to start on it and not serve on a default.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use tatarus_core::{
    BackendName, Clock, KeyCustody, Namespace, PersonId, ResourceUri, ScopeName, SpiffeId,
    SystemClock, TrustDomain, UnixMillis,
};
use tatarus_crypto::{
    AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret,
    SignatureAlgorithm, SigningKey, SoftwareKeyStore, sha256,
};
use tatarus_registry::StateIsolation;
use tatarus_token_service::entry_file::{MIN_ENTRY_REVIEWERS, MINIMAL_ENTRY_SCHEMA};
use tatarus_token_service::{
    MinimalAgentEntry, MinimalBackendEntry, MinimalEntryCatalogDoc, sign_minimal_entry_catalog,
};
use tatarus_tokend::config::Config;
use tatarus_trust::{
    CertificateRequest, NodeCertificateRequest, NodeChain, Role, TRUST_ROOTS_SCHEMA, TrustRoot,
    TrustRootsDocument, TrustSigner, WorkingKeyClass, issue_key_certificate,
    issue_node_certificate, payload_type, sign_statement,
};
use tempfile::TempDir;

const DOMAIN: &str = "prod.tatarus.internal";
const HOUR: Duration = Duration::from_secs(60 * 60);

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/{ns}/sa/{sa}")).unwrap()
}

fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

/// Reports hardware custody over a software store, to make the files a deployment with a
/// hardware key manager would have.
struct HardwareManager<'a>(&'a SoftwareKeyStore);

impl KeyManager for HardwareManager<'_> {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }
    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.0.root_public_key(class)
    }
    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        self.0.sign_with_root(class, caller, message)
    }
    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.0.derive(master, caller, info)
    }
}

/// Everything a deployment's files hold, valid as of now, written to a directory.
struct Deployment {
    dir: TempDir,
    now: UnixMillis,
    service: SpiffeId,
    reviewers: [SigningKey; 2],
    roots_bytes: Vec<u8>,
    roots: tatarus_trust::TrustRoots,
    node_key: SigningKey,
    node_chain: NodeChain,
}

impl Deployment {
    fn path(&self, file: &str) -> PathBuf {
        self.dir.path().join(file)
    }

    fn new() -> Self {
        Self::under(KeyCustody::Evaluation)
    }

    /// A deployment whose roots and certificates state `custody`.
    fn under(custody: KeyCustody) -> Self {
        let dir = TempDir::new().unwrap();
        let now = SystemClock.now();
        let before = UnixMillis(now.0.saturating_sub(3_600_000));
        let after = now.plus(HOUR.saturating_mul(24 * 100));
        let service = spiffe("tatarus-system", "token-service");
        let enrolment = spiffe("tatarus-system", "enrolment");
        let store = SoftwareKeyStore::create(
            &dir.path().join("km"),
            AccessPolicy {
                issuer: service.clone(),
                revocation: spiffe("tatarus-system", "revocation"),
                freshness: spiffe("tatarus-system", "freshness"),
                enrolment: enrolment.clone(),
                ledger_checkpoint: spiffe("tatarus-system", "audit-ledger"),
                agent_card: spiffe("tatarus-system", "registry"),
                argument_hash: spiffe("tatarus-system", "gateway-hash"),
                session_seal: spiffe("tatarus-system", "gateway-session"),
                approval_code: spiffe("tatarus-system", "approval-verifier"),
                subject_map: service.clone(),
            },
        )
        .unwrap();
        let hardware = HardwareManager(&store);
        let manager: &dyn KeyManager = match custody {
            KeyCustody::Hardware => &hardware,
            KeyCustody::Evaluation => &store,
        };
        let reviewers = [
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
            SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        ];
        let document = TrustRootsDocument {
            schema: TRUST_ROOTS_SCHEMA.to_owned(),
            version: 1,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            custody,
            roots: RootKeyClass::ALL
                .into_iter()
                .map(|class| TrustRoot {
                    class,
                    key: manager.root_public_key(class).unwrap(),
                    not_before: before,
                    not_after: after,
                })
                .collect(),
            signers: reviewers
                .iter()
                .zip(["person:7f3a9c01", "person:7f3a9c02"])
                .map(|(key, person)| TrustSigner {
                    subject: PersonId::parse(person).unwrap(),
                    key: key.public_key(),
                    roles: BTreeSet::from([Role::RegistryReviewer]),
                    not_after: after,
                })
                .collect(),
        };
        let roots_bytes = tatarus_canon::canonical_bytes_of(&document).unwrap();
        let roots = tatarus_trust::TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            manager,
            RootKeyClass::Enrolment,
            &enrolment,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment.clone(),
                pod_uid: None,
                issued_at: before,
                not_before: before,
                not_after: now.plus(HOUR.saturating_mul(10)),
            },
        )
        .unwrap();
        let node_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let node_chain = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: node_key.public_key(),
                subject: service.clone(),
                pod_uid: None,
                issued_at: before,
                not_before: before,
                not_after: now.plus(HOUR),
            },
        )
        .unwrap();
        drop(store);

        let deployment = Self {
            dir,
            now,
            service,
            reviewers,
            roots_bytes,
            roots,
            node_key,
            node_chain,
        };
        fs::create_dir(deployment.path("state")).unwrap();
        deployment.write("trust-roots.json", &deployment.roots_bytes);
        deployment.write_catalog(1, 2);
        deployment.write_node_key(&deployment.node_key);
        deployment.write(
            "node-chain.json",
            &serde_json::to_vec(&deployment.node_chain).unwrap(),
        );
        deployment.write("entry.pub", &[7; 32]);
        deployment.write("freshness.pub", &[8; 32]);
        deployment
    }

    fn write(&self, file: &str, bytes: &[u8]) {
        let path = self.path(file);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn write_node_key(&self, key: &SigningKey) {
        self.write("node.key", &key.to_pkcs8().unwrap());
    }

    /// The catalog document at `version`: one agent that may reach one payments tool.
    fn catalog_doc(&self, version: u64) -> MinimalEntryCatalogDoc {
        let finance = Namespace::parse("finance").unwrap();
        let refund = ScopeName::parse("payments:refund").unwrap();
        MinimalEntryCatalogDoc {
            federation: Vec::new(),
            schema: MINIMAL_ENTRY_SCHEMA.to_owned(),
            version,
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            edge_initiators: BTreeSet::from([spiffe("tatarus-system", "gateway-edge")]),
            forwarding_gateways: BTreeSet::new(),
            agents: vec![MinimalAgentEntry {
                name: name("specialist-agent"),
                namespace: finance.clone(),
                spiffe_id: spiffe("finance", "specialist-agent"),
                resource_uri: Some(ResourceUri::parse("https://specialist.internal/a2a").unwrap()),
                image_digest: sha256(b"specialist-image-v1"),
                state_isolation: Some(StateIsolation::SingleUser),
                max_hops: Some(2),
                supported_scopes: BTreeSet::new(),
                allowed_targets: BTreeMap::from([(
                    name("payments-mcp"),
                    BTreeSet::from([refund.clone()]),
                )]),
            }],
            backends: vec![MinimalBackendEntry {
                name: name("payments-mcp"),
                namespace: finance,
                spiffe_id: spiffe("finance", "payments-mcp"),
                resource_uri: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
                agentic: Some(false),
                supported_scopes: BTreeSet::from([refund]),
                cumulative_limits: BTreeMap::new(),
                high_impact_tools: BTreeSet::new(),
                read_only_tools: BTreeMap::new(),
                external_sink: false,
                destructive_scopes: BTreeSet::new(),
            }],
        }
    }

    /// The catalog at `version`, signed by the first `signers` reviewers.
    fn write_catalog(&self, version: u64, signers: usize) {
        self.write_doc(self.catalog_doc(version), signers);
    }

    fn write_doc(&self, doc: MinimalEntryCatalogDoc, signers: usize) {
        let signers: Vec<&dyn tatarus_crypto::Signer> = self
            .reviewers
            .iter()
            .take(signers)
            .map(|key| key as &dyn tatarus_crypto::Signer)
            .collect();
        let bytes = if signers.len() >= MIN_ENTRY_REVIEWERS {
            let count = signers.len();
            sign_minimal_entry_catalog(&doc, &self.roots, &signers, count, self.now).unwrap()
        } else {
            // The signing helper refuses to emit a catalog the loader would refuse, which is the
            // right behaviour for production and the wrong one for this test: here the bytes a
            // careless or hostile signer could produce are built one level down, so that the
            // loader's own floor is what is being exercised.
            let payload = tatarus_canon::canonical_bytes_of(&doc).unwrap();
            let envelope = sign_statement(payload_type::REGISTRY, &payload, &signers).unwrap();
            tatarus_canon::canonical_bytes_of(&envelope).unwrap()
        };
        self.write("entry-catalog.json", &bytes);
    }

    fn config(&self) -> Value {
        json!({
            "bind": "127.0.0.1:0",
            "identity": {
                "workload_api_socket": self.path("agent.sock"),
                "spiffe_id": self.service,
                "spire_agent_uid": 4242,
            },
            "trust_roots": self.path("trust-roots.json"),
            "trust_roots_sha256": sha256(&self.roots_bytes),
            "issuer": "https://tokens.tatarus.internal",
            "entry_catalog": self.path("entry-catalog.json"),
            "entry_catalog_reviewers": 2,
            "key_store": self.path("km"),
            "state_dir": self.path("state"),
            "receipt_wal": {
                "replicas": [{
                    "host": "127.0.0.1",
                    "port": 7000,
                    "identity": spiffe("tatarus-system", "wal-0"),
                }],
                "node_key": self.path("node.key"),
                "node_chain": self.path("node-chain.json"),
            },
            "revocation": {
                "host": "127.0.0.1",
                "port": 7100,
                "authority": spiffe("tatarus-system", "revocation"),
                "cluster": "cluster-a",
                "entry_key": self.path("entry.pub"),
                "freshness_key": self.path("freshness.pub"),
            },
        })
    }

    fn load(&self, config: &Value) -> anyhow::Result<Config> {
        let path = self.path("tokend.json");
        fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        Config::load(&path)
    }
}

fn refused(result: anyhow::Result<impl std::fmt::Debug>) -> String {
    format!("{:#}", result.unwrap_err())
}

#[test]
fn a_consistent_deployment_passes_the_checks() {
    let deployment = Deployment::new();
    let verified = deployment
        .load(&deployment.config())
        .unwrap()
        .verify()
        .unwrap();
    assert_eq!(verified.catalog_version(), 1);
    assert_eq!(verified.node_subject(), &deployment.service);
}

/// What is in the state directory: each file's name and bytes.
fn state_files(deployment: &Deployment) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(deployment.path("state"))
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

#[test]
fn check_config_runs_beside_a_live_node_and_records_nothing() {
    let deployment = Deployment::new();
    deployment.write_catalog(5, 2);
    // The node that is serving holds the version state, and has recorded version 5.
    let live = deployment
        .load(&deployment.config())
        .unwrap()
        .verify()
        .unwrap();
    assert_eq!(live.catalog_version(), 5);
    let before = state_files(&deployment);

    // The next rollout's catalog is checked while the node serves: the check does not need the
    // lock the node holds.
    deployment.write_catalog(6, 2);
    let checked = deployment
        .load(&deployment.config())
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(checked.catalog_version(), 6);
    assert_eq!(checked.node_subject(), &deployment.service);
    assert_eq!(state_files(&deployment), before, "the check wrote");

    // It did not record version 6, so the node that is running version 5 can restart on it.
    drop(live);
    deployment.write_catalog(5, 2);
    let restarted = deployment
        .load(&deployment.config())
        .unwrap()
        .verify()
        .unwrap();
    assert_eq!(restarted.catalog_version(), 5);
}

#[test]
fn check_config_refuses_what_the_node_would_refuse_and_creates_nothing_on_a_first_start() {
    let deployment = Deployment::new();
    // A first start: the check passes and leaves the state directory as it found it.
    deployment
        .load(&deployment.config())
        .unwrap()
        .check()
        .unwrap();
    assert!(state_files(&deployment).is_empty());

    // After a node has accepted version 5, an older catalog is refused by the check as it is by
    // the node.
    deployment.write_catalog(5, 2);
    drop(
        deployment
            .load(&deployment.config())
            .unwrap()
            .verify()
            .unwrap(),
    );
    deployment.write_catalog(4, 2);
    let config = deployment.load(&deployment.config()).unwrap();
    let message = refused(config.check());
    assert!(
        message.contains("older than one this node accepted"),
        "{message}"
    );
    let message = refused(config.verify());
    assert!(
        message.contains("older than one this node accepted"),
        "{message}"
    );
}

fn pilot_registry(deployment: &Deployment, revoked: bool) -> tatarus_registry::Registry {
    use tatarus_registry::{
        ApproverEntry, Credential, CredentialId, Registry, RegistryFile, sign_registry,
    };

    let file = RegistryFile::new(1, deployment.roots.trust_domain().clone(), deployment.now)
        .with_approver(ApproverEntry {
            person: PersonId::parse("person:operator").unwrap(),
            user: None,
            credentials: vec![Credential {
                credential_id: CredentialId::parse(&tatarus_crypto::b64url_encode(&[7; 16]))
                    .unwrap(),
                public_key: SigningKey::generate(SignatureAlgorithm::Es256)
                    .unwrap()
                    .public_key(),
                rp_id: "approve.eval.example".to_owned(),
                enrolled_at: deployment.now,
            }],
            revoked,
        });
    let [first, second] = &deployment.reviewers;
    let envelope = sign_registry(&file, &[first, second]).unwrap();
    let guard = tatarus_trust::VersionGuard::open(&deployment.path("pilot-registry.json")).unwrap();
    Registry::load_staged(
        &tatarus_canon::canonical_bytes_of(&envelope).unwrap(),
        &deployment.roots,
        &guard,
        deployment.now,
    )
    .unwrap()
}

#[test]
fn approval_pilot_requires_both_authorities_to_match_the_processor() {
    let deployment = Deployment::new();
    let config = deployment.load(&deployment.config()).unwrap();
    let issuer = ResourceUri::parse("https://tokens.tatarus.internal").unwrap();
    let other = ResourceUri::parse("https://tokens.tatarus.internal/other").unwrap();
    let roots = sha256(&deployment.roots_bytes);
    config.check_approval_authorities(&issuer, roots).unwrap();
    assert!(refused(config.check_approval_authorities(&other, roots)).contains("issuer"));
    assert!(
        refused(config.check_approval_authorities(&issuer, sha256(b"other roots")))
            .contains("trust roots")
    );
    assert!(state_files(&deployment).is_empty());
}

fn pilot_config(deployment: &Deployment) -> Value {
    let mut config = deployment.config();
    config["bind"] = json!("127.0.0.1:7400");
    config["replay"] = json!("single_replica_memory");
    config["intent_feed"] = json!({
        "replica": config["receipt_wal"]["replicas"][0],
        "grants": [{
            "workload": spiffe("tatarus-system", "gateway"),
            "kinds": ["dispatch_intent"],
        }],
    });
    config
}

#[test]
fn intent_feeds_use_only_the_checked_receipt_wal_topology() {
    let deployment = Deployment::new();
    let mut config = pilot_config(&deployment);
    let peers: Vec<_> = (0..3u16)
        .map(|n| {
            json!({
                "host": "127.0.0.1", "port": 7000u16.saturating_add(n),
                "identity": spiffe("tatarus-system", &format!("wal-{n}")),
            })
        })
        .collect();
    config["receipt_wal"]["replicas"] = json!(peers);
    config["receipt_wal"]["quorum"] = json!(2);
    for enabled in [false, true] {
        config["intent_feed"]["all_replicas"] = json!(enabled);
        deployment.load(&config).unwrap().check().unwrap();
        for (part, other) in [
            ("host", json!("elsewhere.example")),
            ("port", json!(7001)),
            ("identity", json!(spiffe("tatarus-system", "wal-1"))),
        ] {
            let mut wrong = config.clone();
            wrong["intent_feed"]["replica"][part] = other;
            assert!(
                refused(deployment.load(&wrong).map(drop))
                    .contains("configured Receipt WAL replica")
            );
            let direct: Config = serde_json::from_value(wrong).unwrap();
            assert!(refused(direct.check()).contains("configured Receipt WAL replica"));
        }
    }
    for value in [Value::Null, json!(1), json!("true")] {
        let mut wrong = config.clone();
        wrong["intent_feed"]["all_replicas"] = value;
        assert!(deployment.load(&wrong).is_err());
    }
    for part in ["identity", "port"] {
        let mut duplicate = config.clone();
        duplicate["receipt_wal"]["replicas"][2][part] = peers[1][part].clone();
        assert!(deployment.load(&duplicate).is_err());
    }
    config["receipt_wal"]["quorum"] = json!(1);
    assert!(deployment.load(&config).is_err());
    assert!(state_files(&deployment).is_empty());
}

#[test]
fn hardware_custody_with_several_wal_replicas_requires_every_intent_reader() {
    let deployment = Deployment::under(KeyCustody::Hardware);
    let mut config = pilot_config(&deployment);
    let peers: Vec<_> = (0..3u16)
        .map(|n| {
            json!({
                "host": "127.0.0.1", "port": 7000u16.saturating_add(n),
                "identity": spiffe("tatarus-system", &format!("wal-{n}")),
            })
        })
        .collect();
    config["receipt_wal"]["replicas"] = json!(peers);
    config["receipt_wal"]["quorum"] = json!(2);
    config["intent_feed"]["replica"] = config["receipt_wal"]["replicas"][0].clone();
    let refused_single = refused(deployment.load(&config).unwrap().check());
    assert!(
        refused_single.contains("intent_feed.all_replicas"),
        "{refused_single}"
    );
    config["intent_feed"]["all_replicas"] = json!(true);
    let later = refused(deployment.load(&config).unwrap().check());
    assert!(
        !later.contains("intent_feed.all_replicas"),
        "all_replicas must clear the multi-reader refusal: {later}"
    );

    let evaluation = Deployment::new();
    let mut evaluation_config = pilot_config(&evaluation);
    evaluation_config["receipt_wal"]["replicas"] = config["receipt_wal"]["replicas"].clone();
    evaluation_config["receipt_wal"]["quorum"] = json!(2);
    evaluation_config["intent_feed"]["replica"] =
        evaluation_config["receipt_wal"]["replicas"][0].clone();
    evaluation
        .load(&evaluation_config)
        .unwrap()
        .check()
        .unwrap();
}

#[tokio::test]
async fn test_environment_custody_cannot_be_enabled_by_a_standalone_daemon() {
    let deployment = Deployment::new();
    let mut config = pilot_config(&deployment);
    assert!(
        !deployment
            .load(&config)
            .unwrap()
            .test_environment_evaluation_custody()
    );
    config["test_environment_evaluation_custody"] = json!(true);
    let configured = deployment.load(&config).unwrap();
    assert!(configured.test_environment_evaluation_custody());
    assert!(refused(configured.check()).contains("embedded approval pilot"));
    assert!(refused(configured.verify()).contains("embedded approval pilot"));
    assert!(state_files(&deployment).is_empty());
    assert!(refused(configured.start().await).contains("embedded approval pilot"));
    assert!(state_files(&deployment).is_empty());
    assert!(
        !deployment
            .load(&deployment.config())
            .unwrap()
            .test_environment_evaluation_custody()
    );
}

#[tokio::test]
async fn approval_pilot_rejects_invalid_startup_before_recording_versions() {
    let deployment = Deployment::new();
    let other = Deployment::new();
    let config = pilot_config(&deployment);
    let bind = "127.0.0.1:7400".parse().unwrap();
    for (address, expected) in [
        ("0.0.0.0:7400", "0.0.0.0:7400"),
        ("127.0.0.1:0", "127.0.0.1:0"),
        ("127.0.0.1:7400", "127.0.0.1:7401"),
    ] {
        let mut wrong = config.clone();
        wrong["bind"] = json!(address);
        let result = Box::pin(deployment.load(&wrong).unwrap().start_approval_pilot(
            expected.parse().unwrap(),
            pilot_registry(&deployment, false),
        ))
        .await;
        assert!(refused(result).contains("loopback bind"));
    }
    for (field, value, message) in [
        ("replay", json!("none"), "explicit replay"),
        ("intent_feed", Value::Null, "requires intent_feed"),
    ] {
        let mut wrong = config.clone();
        wrong[field] = value;
        let result = Box::pin(
            deployment
                .load(&wrong)
                .unwrap()
                .start_approval_pilot(bind, pilot_registry(&deployment, false)),
        )
        .await;
        assert!(refused(result).contains(message));
    }
    let mut wrong = config.clone();
    wrong["intent_feed"]["replica"]["port"] = json!(7001);
    assert!(refused(deployment.load(&wrong).map(drop)).contains("configured Receipt WAL replica"));

    let mut wrong = config.clone();
    wrong["intent_feed"]["grants"][0]["kinds"] = json!(["dispatch_outcome"]);
    let result = Box::pin(
        deployment
            .load(&wrong)
            .unwrap()
            .start_approval_pilot(bind, pilot_registry(&deployment, false)),
    )
    .await;
    assert!(refused(result).contains("dispatch_intent writer"));

    // Same domain, different reviewers. A revoked approver and a catalog
    // without an authorized sender are separate refusals.
    for (roots, revoked, message) in [
        (&other, false, "Registry reviewers"),
        (&deployment, true, "no active approver"),
        (&deployment, false, "forwarding gateway"),
    ] {
        let result = Box::pin(
            deployment
                .load(&config)
                .unwrap()
                .start_approval_pilot(bind, pilot_registry(roots, revoked)),
        )
        .await;
        let reason = refused(result);
        assert!(reason.contains(message), "{reason}");
    }
    assert!(state_files(&deployment).is_empty());
    // No pilot settings can turn the normal daemon into a ticket recipient.
    deployment.load(&config).unwrap().check().unwrap();
}

#[test]
fn a_setting_the_process_does_not_know_is_an_error_and_not_ignored() {
    let deployment = Deployment::new();
    let mut config = deployment.config();
    config["receipt_wall"] = json!({});
    assert!(deployment.load(&config).is_err());

    let mut nested = deployment.config();
    nested["revocation"]["clustr"] = json!("cluster-a");
    assert!(deployment.load(&nested).is_err());
}

#[test]
fn the_workload_api_needs_the_account_the_agent_runs_as_and_is_never_left_unchecked() {
    let deployment = Deployment::new();
    let with_identity = |identity: Value| {
        let mut config = deployment.config();
        config["identity"] = identity;
        deployment.load(&config)
    };
    let socket = deployment.path("agent.sock");
    let id = &deployment.service;

    // The account, alone or with a group, is accepted.
    for identity in [
        json!({"workload_api_socket": socket, "spiffe_id": id, "spire_agent_uid": 0}),
        json!({"workload_api_socket": socket, "spiffe_id": id,
               "spire_agent_uid": 4242, "spire_agent_gid": 4242}),
    ] {
        assert!(with_identity(identity.clone()).is_ok(), "{identity}");
    }

    // Left out, the process would take its identity and its trust bundle from whatever listens
    // on the socket. A group does not take the account's place: it was ignored, silently, and an
    // operator who set only it believed the agent was checked.
    for identity in [
        json!({"workload_api_socket": socket, "spiffe_id": id}),
        json!({"workload_api_socket": socket, "spiffe_id": id, "spire_agent_uid": null}),
        json!({"workload_api_socket": socket, "spiffe_id": id, "spire_agent_gid": 4242}),
    ] {
        let error = with_identity(identity.clone())
            .err()
            .unwrap_or_else(|| panic!("{identity} was accepted"));
        let message = format!("{error:#}");
        assert!(message.contains("spire_agent_uid is required"), "{message}");
    }

    // Files that a sidecar rotates have no agent to check, and are as they were.
    assert!(
        with_identity(json!({
            "certificate_chain": deployment.path("chain.pem"),
            "private_key": deployment.path("key.pem"),
            "trust_bundle": deployment.path("bundle.pem"),
        }))
        .is_ok()
    );
}

#[test]
fn the_receipt_wal_deadline_is_a_real_deadline_inside_the_request_deadline() {
    let deployment = Deployment::new();
    let with = |request_timeout_ms: Option<u64>, deadline_ms: Option<u64>| {
        let mut config = deployment.config();
        if let Some(ms) = request_timeout_ms {
            config["request_timeout_ms"] = json!(ms);
        }
        if let Some(ms) = deadline_ms {
            config["receipt_wal"]["deadline_ms"] = json!(ms);
        }
        deployment.load(&config)
    };

    // Absent, the specification's 15 ms applies. Anything from one millisecond to the request's
    // own deadline (250 ms unless the configuration says otherwise) is accepted.
    for (request_timeout, deadline) in [
        (None, None),
        (None, Some(1)),
        (None, Some(15)),
        (None, Some(250)),
        (Some(100), Some(100)),
        (Some(2_000), Some(2_000)),
    ] {
        assert!(
            with(request_timeout, deadline).is_ok(),
            "{request_timeout:?} {deadline:?}"
        );
    }

    // Zero fails every record, so the service would start and refuse every mint. A deadline
    // longer than the request's is one the request cannot wait for.
    for (request_timeout, deadline) in [
        (None, Some(0)),
        (None, Some(251)),
        (None, Some(60_000)),
        (Some(100), Some(101)),
        (Some(2_000), Some(2_001)),
        // The largest number the configuration's JSON can carry.
        (None, Some(9_007_199_254_740_991)),
    ] {
        let error = with(request_timeout, deadline)
            .err()
            .unwrap_or_else(|| panic!("{request_timeout:?} {deadline:?} was accepted"));
        let message = format!("{error:#}");
        assert!(
            message.contains("receipt_wal.deadline_ms"),
            "{request_timeout:?} {deadline:?}: {message}"
        );
    }
}

#[test]
fn trust_roots_that_are_not_the_pinned_ones_are_refused() {
    let deployment = Deployment::new();
    let mut config = deployment.config();
    config["trust_roots_sha256"] = serde_json::to_value(sha256(b"other roots")).unwrap();
    let message = refused(deployment.load(&config).unwrap().verify());
    assert!(message.contains("trust roots"), "{message}");
}

#[test]
fn a_catalog_that_fewer_reviewers_signed_than_the_floor_is_refused() {
    let deployment = Deployment::new();
    deployment.write_catalog(1, 1);
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("entry catalog"), "{message}");
}

#[test]
fn a_catalog_that_was_changed_after_signing_is_refused() {
    let deployment = Deployment::new();
    let path = deployment.path("entry-catalog.json");
    let mut bytes = fs::read(&path).unwrap();
    // Change one character inside the signed payload. The file stays well-formed JSON, so the
    // only thing left to refuse it is the signature over the bytes that were changed.
    let marker = b"\"payload\":\"";
    let start = bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap()
        + marker.len()
        + 20;
    bytes[start] = if bytes[start] == b'A' { b'B' } else { b'A' };
    assert!(serde_json::from_slice::<Value>(&bytes).is_ok());
    deployment.write("entry-catalog.json", &bytes);
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("entry catalog"), "{message}");
}

#[test]
fn a_catalog_signed_by_people_the_roots_do_not_list_is_refused() {
    // Two signatures satisfy the floor on a count, but the keys are not registry reviewers in the
    // pinned roots, so the count means nothing.
    let deployment = Deployment::new();
    let strangers = [
        SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
        SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
    ];
    let signers: Vec<&dyn tatarus_crypto::Signer> = strangers
        .iter()
        .map(|key| key as &dyn tatarus_crypto::Signer)
        .collect();
    let payload = tatarus_canon::canonical_bytes_of(&deployment.catalog_doc(1)).unwrap();
    let envelope = sign_statement(payload_type::REGISTRY, &payload, &signers).unwrap();
    deployment.write(
        "entry-catalog.json",
        &tatarus_canon::canonical_bytes_of(&envelope).unwrap(),
    );
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("entry catalog"), "{message}");
}

#[test]
fn an_older_catalog_is_refused_after_a_newer_one_was_accepted() {
    let deployment = Deployment::new();
    deployment.write_catalog(5, 2);
    let first = deployment.load(&deployment.config()).unwrap().verify();
    assert_eq!(first.unwrap().catalog_version(), 5);

    // A rollback: the file is replaced with the signed catalog of an earlier version. It is
    // validly signed, which is why the process has to remember what it has accepted.
    deployment.write_catalog(4, 2);
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("older"), "{message}");

    // A newer one is accepted.
    deployment.write_catalog(6, 2);
    let third = deployment.load(&deployment.config()).unwrap().verify();
    assert_eq!(third.unwrap().catalog_version(), 6);
}

#[test]
fn a_node_key_that_the_chain_does_not_certify_is_refused() {
    let deployment = Deployment::new();
    deployment.write_node_key(&SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("node"), "{message}");
}

#[test]
fn issuance_observation_requires_evaluation_roots_before_opening_keys() {
    for custody in [KeyCustody::Evaluation, KeyCustody::Hardware] {
        let deployment = Deployment::under(custody);
        let mut config = deployment.config();
        config["test_environment_delegation_check"] = json!("true");
        assert!(deployment.load(&config).is_err());
        config["test_environment_delegation_check"] = json!(true);
        let selected = deployment.load(&config).unwrap();
        if custody == KeyCustody::Evaluation {
            selected.check().unwrap();
        } else {
            let reason = "delegation check requires evaluation custody";
            assert!(refused(selected.check()).contains(reason));
            assert!(refused(selected.verify()).contains(reason));
        }
        assert!(state_files(&deployment).is_empty());
    }
}

#[test]
fn a_node_key_from_a_file_is_refused_under_a_chain_that_claims_hardware_custody() {
    let deployment = Deployment::under(KeyCustody::Hardware);
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("claims hardware custody"), "{message}");
}

#[test]
fn the_wal_requires_one_explicit_key_source_and_never_falls_back() {
    let deployment = Deployment::new();
    let mut config = deployment.config();
    let path = deployment.path("wal-hardware.json");
    config["receipt_wal"]["node_pkcs11"] = json!(path);
    assert!(refused(deployment.load(&config).map(|_| ())).contains("exactly one"));
    config["receipt_wal"]["node_key"] = Value::Null;
    assert!(deployment.load(&config).is_err());
    config["receipt_wal"]
        .as_object_mut()
        .unwrap()
        .remove("node_key");
    // The existing software key is still available on disk. Neither check
    // nor startup may read it in place of a hardware signer.
    let selected = deployment.load(&config).unwrap();
    assert!(refused(selected.check()).contains("hardware roots"));
    assert!(refused(selected.verify()).contains("hardware roots"));
    config["receipt_wal"]
        .as_object_mut()
        .unwrap()
        .remove("node_pkcs11");
    assert!(refused(deployment.load(&config).map(|_| ())).contains("exactly one"));
}

#[test]
fn hardware_signer_settings_fail_closed_before_any_module_load() {
    let deployment = Deployment::under(KeyCustody::Hardware);
    let path = deployment.path("wal-hardware.json");
    let mut config = deployment.config();
    config["receipt_wal"]
        .as_object_mut()
        .unwrap()
        .remove("node_key");
    config["receipt_wal"]["node_pkcs11"] = json!(path);
    let selected = deployment.load(&config).unwrap();
    assert!(refused(selected.check()).contains("open the WAL PKCS#11 configuration"));
    for data in [
        br#"{"key_label":"a","key_label":"b"}"#.to_vec(),
        br#"{"module":"/missing","token_label":"wal","key_label":"node","pin_file":"/missing","extra":true}"#.to_vec(),
        vec![b' '; 65537],
    ] {
        fs::write(&path, data).unwrap();
        assert!(refused(selected.check()).contains("parse the WAL PKCS#11 configuration"));
    }
    let settings = json!({"module": deployment.path("missing"), "token_label": "wal",
                          "pin_file": deployment.path("missing-pin"), "key_label": "audit"});
    fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
    assert!(refused(selected.check()).contains("certified WAL signing key"));
    assert!(refused(selected.verify()).contains("certified WAL signing key"));
}

#[test]
fn a_key_store_that_is_readable_by_others_is_refused() {
    let deployment = Deployment::new();
    let store = deployment.path("km");
    fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
    let message = refused(deployment.load(&deployment.config()).unwrap().verify());
    assert!(message.contains("key store"), "{message}");
}

#[test]
fn a_file_that_others_can_write_is_not_read() {
    let deployment = Deployment::new();
    for file in [
        "trust-roots.json",
        "entry-catalog.json",
        "node.key",
        "node-chain.json",
    ] {
        let path = deployment.path(file);
        let before = fs::metadata(&path).unwrap().permissions();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            deployment
                .load(&deployment.config())
                .unwrap()
                .verify()
                .is_err(),
            "{file} was read though others could write it"
        );
        fs::set_permissions(&path, before).unwrap();
    }
    // And with every file restored it passes again, so the refusals were the permissions.
    assert!(
        deployment
            .load(&deployment.config())
            .unwrap()
            .verify()
            .is_ok()
    );
}

#[test]
fn a_node_key_that_others_can_read_is_refused_and_a_public_file_that_they_can_read_is_not() {
    let deployment = Deployment::new();
    let load = || deployment.load(&deployment.config()).unwrap().verify();

    // The audit key signs the record of every mint: a copy another account can read is a key it
    // can sign with.
    let key = deployment.path("node.key");
    for mode in [0o640, 0o604, 0o644, 0o440] {
        fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
        let message = format!("{:#}", load().err().unwrap());
        assert!(message.contains("node key"), "mode {mode:o}: {message}");
    }
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load().is_ok());

    // What is published may be read by anyone: the check on it is who can write it.
    for file in [
        "trust-roots.json",
        "entry-catalog.json",
        "node-chain.json",
        "entry.pub",
    ] {
        let path = deployment.path(file);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(load().is_ok());
}

#[test]
fn a_configuration_that_others_can_write_is_not_read() {
    let deployment = Deployment::new();
    let path = deployment.path("tokend.json");
    fs::write(&path, serde_json::to_vec(&deployment.config()).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(Config::load(&path).is_err());
}

#[test]
fn an_allowance_that_is_not_one_is_refused_when_the_configuration_is_read() {
    let deployment = Deployment::new();
    // Refused on load, which is what `check-config` runs, and not at the first request.
    for admission in [
        json!({ "edge": { "burst": 0, "per_minute": 60 } }),
        json!({ "agent": { "burst": 60, "per_minute": 0 } }),
        json!({ "agent": { "burst": 60, "per_minute": 6_000_001 } }),
        json!({ "gateway": { "burst": 100_001, "per_minute": 60 } }),
        json!({ "gateway": { "burst": 60 } }),
        json!({ "tenant": { "burst": 60, "per_minute": 60 } }),
        json!({ "agent": { "burst": 60, "per_minute": 60, "unlimited": true } }),
    ] {
        let mut config = deployment.config();
        config["admission"] = admission.clone();
        assert!(deployment.load(&config).is_err(), "{admission}");
    }
    for admission in [
        json!({}),
        json!({ "edge": { "burst": 1, "per_minute": 1 } }),
        json!({
            "edge": { "burst": 100, "per_minute": 600 },
            "agent": { "burst": 100, "per_minute": 3000 },
            "gateway": { "burst": 100_000, "per_minute": 6_000_000 }
        }),
    ] {
        let mut config = deployment.config();
        config["admission"] = admission.clone();
        assert!(deployment.load(&config).is_ok(), "{admission}");
    }
}

#[test]
fn a_request_deadline_outside_its_range_is_refused() {
    let deployment = Deployment::new();
    for timeout in [0, 2_001, u64::MAX] {
        let mut config = deployment.config();
        config["request_timeout_ms"] = json!(timeout);
        assert!(deployment.load(&config).is_err(), "{timeout}");
    }
    let mut config = deployment.config();
    config["request_timeout_ms"] = json!(250);
    assert!(deployment.load(&config).is_ok());
}

#[test]
fn postgres_replay_is_explicit_strict_and_checked_without_a_connection() {
    let deployment = Deployment::new();
    let mut config = deployment.config();
    for mode in [json!("none"), json!("single_replica_memory")] {
        config["replay"] = mode;
        deployment.load(&config).unwrap().check().unwrap();
    }
    config["replay"] = json!({"postgres": {
        "address": "127.0.0.1:5432",
        "identity": spiffe("tatarus-system","postgres"),
        "database": "tokens",
        "writer": "proof_writer"
    }});
    deployment.load(&config).unwrap().check().unwrap();
    assert!(state_files(&deployment).is_empty());
    for (field, value) in [
        ("address", "127.0.0.1:0"),
        ("address", "0.0.0.0:5432"),
        ("database", "tokens\0"),
        ("writer", ""),
        ("identity", "postgres"),
        ("sslmode", "disable"),
        ("fallback", "single_replica_memory"),
    ] {
        let mut bad = config.clone();
        bad["replay"]["postgres"][field] = json!(value);
        assert!(deployment.load(&bad).is_err(), "{field}");
    }
}

fn use_pem_identity(deployment: &Deployment, config: &mut Value) {
    let ca = tatarus_devpki::DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap();
    let cert = ca
        .issue_workload(&deployment.service, None, HOUR, deployment.now)
        .unwrap();
    deployment.write("cert.pem", cert.cert_chain_pem().as_bytes());
    deployment.write("key.pem", cert.private_key_pem().as_bytes());
    deployment.write("ca.pem", ca.bundle_pem().as_bytes());
    config["identity"] = json!({
        "certificate_chain": deployment.path("cert.pem"),
        "private_key": deployment.path("key.pem"),
        "trust_bundle": deployment.path("ca.pem")
    });
}

#[tokio::test]
async fn approval_pilot_binds_with_separate_intent_writer_and_exchange_sender() {
    let deployment = Deployment::new();
    let mut catalog = deployment.catalog_doc(2);
    catalog
        .forwarding_gateways
        .insert(spiffe("tatarus-system", "sender"));
    deployment.write_doc(catalog, 2);
    let mut config = pilot_config(&deployment);
    use_pem_identity(&deployment, &mut config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    config["bind"] = json!(address);
    drop(listener);
    let (running, _endpoint) = Box::pin(
        deployment
            .load(&config)
            .unwrap()
            .start_approval_pilot(address, pilot_registry(&deployment, false)),
    )
    .await
    .unwrap();
    assert_eq!(running.local_addr().unwrap(), address);
}

#[tokio::test]
async fn unreachable_proof_writer_prevents_startup() {
    let deployment = Deployment::new();
    let mut config = deployment.config();
    use_pem_identity(&deployment, &mut config);
    let stalled = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    config["replay"] = json!({"postgres": {
        "address": stalled.local_addr().unwrap(),
        "identity": spiffe("tatarus-system","postgres"),
        "database": "tokens",
        "writer": "proof_writer"
    }});
    let Err(error) = deployment.load(&config).unwrap().start().await else {
        panic!("started without the configured writer");
    };
    assert!(
        error.to_string().contains("PostgreSQL proof writer"),
        "{error:#}"
    );
}

#[test]
fn signed_federation_is_validated_before_the_catalog_version_advances() {
    let deployment = Deployment::new();
    let no_replay_config = deployment.load(&deployment.config()).unwrap();
    let mut with_replay = deployment.config();
    with_replay["replay"] = json!("single_replica_memory");
    let config = deployment.load(&with_replay).unwrap();
    let key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let binding = json!({
        "name": "finance-idp",
        "edge": spiffe("tatarus-system", "gateway-edge"),
        "entry_agent": "specialist-agent",
        "provider": "keycloak",
        "issuer": "https://idp.example/realms/finance",
        "audience": "https://edge.example/finance",
        "client_id": "edge-web",
        "keys": {"current": key.public_key()},
    });
    let write = |bindings: Value| {
        let mut catalog = serde_json::to_value(deployment.catalog_doc(2)).unwrap();
        catalog["federation"] = bindings;
        let signers: [&dyn tatarus_crypto::Signer; 2] =
            [&deployment.reviewers[0], &deployment.reviewers[1]];
        let payload = tatarus_canon::canonical_bytes_of(&catalog).unwrap();
        let envelope = sign_statement(payload_type::REGISTRY, &payload, &signers).unwrap();
        deployment.write(
            "entry-catalog.json",
            &tatarus_canon::canonical_bytes_of(&envelope).unwrap(),
        );
    };

    write(json!([binding]));
    assert!(
        no_replay_config
            .check()
            .unwrap_err()
            .to_string()
            .contains("replay store"),
        "signed federation routes must be refused under ReplayMode::None"
    );
    assert_eq!(config.check().unwrap().catalog_version(), 2);
    let before = state_files(&deployment);
    let mut duplicate = binding.clone();
    duplicate["issuer"] = json!("https://second.example/realms/finance");
    duplicate["name"] = json!("second-idp");
    write(json!([binding, duplicate]));
    assert!(config.check().is_err());
    assert!(config.verify().is_err());
    for (field, value) in [
        ("entry_agent", json!("absent-agent")),
        ("edge", json!(spiffe("tatarus-system", "other-edge"))),
        ("keys", json!({})),
        (
            "keys",
            json!({"first": key.public_key(), "second": key.public_key()}),
        ),
        (
            "keys",
            json!({"current": {"kty": "EC", "x": "invalid", "y": "invalid", "crv": "P-256"}}),
        ),
        ("provider", json!("entra")),
    ] {
        let mut rejected = binding.clone();
        rejected[field] = value;
        write(json!([rejected]));
        assert!(config.check().is_err(), "{field}");
        assert!(config.verify().is_err(), "{field}");
    }
    let mut service = binding.clone();
    service["workload"] = json!({
        "subject": "batch-service",
        "spiffe_id": spiffe("finance", "specialist-agent"),
        "owner": "usr_7c1f3a9e5b2d4f08"
    });
    write(json!([service]));
    assert_eq!(config.check().unwrap().catalog_version(), 2);
    for (field, value) in [
        ("spiffe_id", json!(spiffe("finance", "different-agent"))),
        ("spiffe_id", json!(spiffe("other", "specialist-agent"))),
        ("subject", json!("")),
        ("subject", json!("ambiguous:name")),
        ("subject", json!("white space")),
        ("owner", json!("unassigned")),
        (
            "entra_object_id",
            json!("8637734b-b23e-4150-9af8-e966be9ef30b"),
        ),
    ] {
        let mut bad = service.clone();
        bad["workload"][field] = value;
        write(json!([bad]));
        assert!(config.verify().is_err(), "{field}");
    }
    // Entra emits both GUIDs in lower case and they are compared exactly, so
    // any other spelling would pass review and then never match a token.
    let directory = "65571180-fa4b-4c3d-a940-f61dcfa814fa";
    let object = "8637734b-b23e-4150-9af8-e966be9ef30b";
    let entra = |directory: &str, object: &str| {
        let mut route = service.clone();
        route["provider"] = json!("entra");
        let issuer = format!("https://login.microsoftonline.com/{directory}/v2.0");
        route["issuer"] = json!(issuer);
        route["workload"]["entra_object_id"] = json!(object);
        route
    };
    write(json!([entra(directory, object)]));
    assert_eq!(config.check().unwrap().catalog_version(), 2);
    // Each spelling changes one thing about a GUID that was just accepted.
    let spellings = |id: &str| {
        [
            ("upper case", id.to_ascii_uppercase()),
            ("mixed case", id.replacen('a', "A", 1)),
            ("too short", id.chars().take(35).collect()),
            ("too long", format!("{id}0")),
            ("no hyphen", id.replacen('-', "0", 1)),
            ("misplaced hyphen", id.replacen("0-", "-0", 1)),
            ("not hexadecimal", id.replacen('a', "g", 1)),
        ]
    };
    let objects = spellings(object).map(|(case, id)| (case, "object", entra(directory, &id)));
    let issuers = spellings(directory).map(|(case, id)| (case, "issuer", entra(&id, object)));
    for (case, field, route) in objects.into_iter().chain(issuers) {
        write(json!([route]));
        assert!(config.check().is_err(), "{case} {field}");
        assert!(config.verify().is_err(), "{case} {field}");
    }
    assert_eq!(state_files(&deployment), before);
    let mut missing_owner = service.clone();
    missing_owner["workload"]
        .as_object_mut()
        .unwrap()
        .remove("owner");
    let mut missing_oid = service.clone();
    missing_oid["provider"] = json!("entra");
    missing_oid["issuer"] =
        json!("https://login.microsoftonline.com/65571180-fa4b-4c3d-a940-f61dcfa814fa/v2.0");
    let mut mismatched_client = service.clone();
    mismatched_client["provider"] = json!("okta");
    let mut null_route = service;
    null_route["workload"] = Value::Null;
    for bad in [missing_owner, missing_oid, mismatched_client, null_route] {
        write(json!([bad]));
        assert!(config.verify().is_err());
    }
    let mut private = binding.clone();
    private["keys"]["current"]["d"] = json!("invalid");
    write(json!([private]));
    assert!(config.verify().is_err());
    assert_eq!(state_files(&deployment), before);

    write(json!([binding]));
    assert_eq!(config.verify().unwrap().catalog_version(), 2);
    // An earlier signed catalog omitted the field and allowed ordinary roots.
    deployment.write_catalog(1, 2);
    assert!(config.check().is_err());
    assert!(config.verify().is_err());
}

#[test]
fn a_restart_cannot_change_revocation_streams_to_forget_the_prior_head() {
    let deployment = Deployment::new();
    let cfg = deployment.config();
    let original = deployment.load(&cfg).unwrap();
    drop(original.verify().unwrap());
    let before = state_files(&deployment);
    let mut changed = cfg;
    changed["revocation"]["cluster"] = json!("other-cluster");
    let other = deployment.load(&changed).unwrap();
    assert!(
        other.check().is_err(),
        "preflight accepted a different stream"
    );
    assert!(
        other.verify().is_err(),
        "restart accepted a different stream"
    );
    assert_eq!(before, state_files(&deployment));
    assert!(original.verify().is_ok());
}

#[test]
fn rejected_upgrade_does_not_pin_a_new_revocation_stream() {
    let deployment = Deployment::new();
    // The previous release retained a catalog but no revocation stream.
    let state = deployment.path("state/token-service-versions.json");
    tatarus_trust::VersionGuard::open(&state)
        .unwrap()
        .accept("entry-catalog", DOMAIN, 5, &sha256(b"prior catalog"))
        .unwrap();
    let before = state_files(&deployment);
    let mut stale = deployment.config();
    stale["revocation"]["cluster"] = json!("wrong-cluster");
    let candidate = deployment.load(&stale).unwrap();
    assert!(candidate.check().is_err());
    assert!(refused(candidate.verify()).contains("entry catalog"));
    assert!(
        state_files(&deployment) == before,
        "failed upgrade changed durable state"
    );

    deployment.write_catalog(6, 2);
    deployment.write_node_key(&SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    assert!(candidate.verify().is_err());
    assert!(
        state_files(&deployment) == before,
        "invalid node key changed durable state"
    );
    deployment.write_node_key(&deployment.node_key);
    let corrected = deployment.load(&deployment.config()).unwrap();
    corrected.check().unwrap();
    corrected.verify().unwrap();
}

#[test]
fn signed_cumulative_limits_cannot_boot_with_process_local_totals() {
    let deployment = Deployment::new();
    let mut doc = deployment.catalog_doc(2);
    doc.backends.first_mut().unwrap().cumulative_limits.insert(
        tatarus_core::ToolName::parse("refund.create").unwrap(),
        tatarus_token_service::CumulativeLimit {
            argument: "amount_minor".to_owned(),
            window_secs: 3600,
            max_minor_units: 500,
        },
    );
    deployment.write_doc(doc, 2);
    let mut cfg = deployment.config();
    for mode in [json!("none"), json!("single_replica_memory")] {
        cfg["replay"] = mode;
        let checked = deployment.load(&cfg).unwrap();
        assert!(refused(checked.check()).contains("cumulative"));
        assert!(refused(checked.verify()).contains("cumulative"));
    }
    cfg["replay"] = json!({"postgres":{
        "address":"127.0.0.1:5432", "identity":spiffe("tatarus-system","postgres"),
        "database":"tatarus", "writer":"proof_writer"
    }});
    assert_eq!(
        deployment
            .load(&cfg)
            .unwrap()
            .check()
            .unwrap()
            .catalog_version(),
        2
    );
}

#[test]
fn key_store_and_pkcs11_cannot_both_be_set() {
    let deployment = Deployment::new();
    let mut cfg = deployment.config();
    cfg["pkcs11"] = json!({
        "module": "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "token_label": "tatarus",
        "pin_file": deployment.path("pin"),
        "access": {
            "issuer": spiffe("tatarus-system", "issuer"),
            "revocation": spiffe("tatarus-system", "revocation"),
            "freshness": spiffe("tatarus-system", "freshness"),
            "enrolment": spiffe("tatarus-system", "enrolment"),
            "ledger_checkpoint": spiffe("tatarus-system", "ledger"),
            "agent_card": spiffe("tatarus-system", "registry"),
            "argument_hash": spiffe("tatarus-system", "gateway-hash"),
            "session_seal": spiffe("tatarus-system", "gateway-session"),
            "approval_code": spiffe("tatarus-system", "approvals"),
            "subject_map": spiffe("tatarus-system", "subject-map"),
        }
    });
    let Err(err) = deployment.load(&cfg) else {
        panic!("a config with both key managers must be refused");
    };
    let message = format!("{err:#}");
    assert!(message.contains("cannot both be set"), "{message}");
}

#[test]
fn a_config_with_neither_key_store_nor_pkcs11_is_refused() {
    let deployment = Deployment::new();
    let mut cfg = deployment.config();
    cfg.as_object_mut().unwrap().remove("key_store");
    let Err(err) = deployment.load(&cfg) else {
        panic!("a config with no key manager must be refused");
    };
    let message = format!("{err:#}");
    assert!(message.contains("key_store or pkcs11"), "{message}");
}
