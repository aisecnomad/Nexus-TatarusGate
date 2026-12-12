//! Authenticated AdmissionReview over TCP plus the durable discovery ledger.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

#[path = "../../../tests/support/postgres.rs"]
mod fixture;
#[path = "../../../tests/support/kube_apiserver.rs"]
mod kubernetes;
#[path = "admission/mesh.rs"]
mod mesh;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use fixture::{DATABASE, Database, WRITER};
use http::{Request, StatusCode, header::CONTENT_TYPE};
use http_body_util::Full;
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    Clock, Namespace, ScopeName, Sha256Digest, SpiffeId, SystemClock, TrustDomain, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, dsse, sha256};
use tatarus_devpki::{DevCa, LeafTemplate};
use tatarus_governance::admission::{HoldReader, Rule, Webhook};
use tatarus_governance::discovery::webhook::{Findings, MeshEvidence, MeshSource};
use tatarus_governance::discovery::{
    self, Finding, LedgerError, POSTGRES_SCHEMA, PostgresAdmission, PostgresLedger, Report,
    ScannerPin,
};
use tatarus_governance::provenance::{BuildLevel, BuilderPin};
use tatarus_governance::{SigningPin, inventory};
use tatarus_net::{
    Client, Destination, ExpectedServer, IdentitySource, ServerLimits, ServerTlsPolicy,
    WorkloadIdentity, client_config, read_limited, serve, server_config,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_postgres::{Config, NoTls, config::SslMode};

const TTL: Duration = Duration::from_secs(180);
const PATIENCE: Duration = Duration::from_secs(2);
const REVISION: &str = "c91fb525e4b4bc586845e47eda12898d8d926ac5";
const IMAGE: &str = "images.fixture.test/apps/worker";
const PUBLISHER: &str = "system:serviceaccount:finance:publisher";

fn identity(name: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://discovery.test/ns/finance/sa/{name}")).unwrap()
}

fn tenant() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn discovery_scope() -> ScopeName {
    ScopeName::parse("cluster:north").unwrap()
}

fn trust_domain() -> TrustDomain {
    TrustDomain::parse("discovery.test").unwrap()
}

fn m_tls(ca: &DevCa, id: &SpiffeId, now: UnixMillis) -> Arc<IdentitySource> {
    let cert = ca.issue_workload(id, None, TTL, now).unwrap();
    IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            cert.cert_chain_pem().as_bytes(),
            cert.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    )
}

fn signing_pin(key: &SigningKey, now: UnixMillis) -> SigningPin {
    SigningPin {
        key_id: key.key_id(),
        key: key.public_key(),
        valid_from: now,
        valid_until: now.plus(TTL),
    }
}

fn sign<T: serde::Serialize>(typ: &str, value: &T, key: &SigningKey) -> Vec<u8> {
    let body = canonical_bytes_of(value).unwrap();
    canonical_bytes_of(&dsse::sign(typ, &body, &[key]).unwrap()).unwrap()
}

fn release_rule(name: &str, now: UnixMillis, wrong_source: bool) -> Rule {
    release_for_image(name, now, wrong_source, sha256(name.as_bytes()))
}

fn release_for_image(name: &str, now: UnixMillis, wrong_source: bool, image: Sha256Digest) -> Rule {
    release_for_repository(name, now, wrong_source, IMAGE, image)
}

fn release_for_repository(
    name: &str,
    now: UnixMillis,
    wrong_source: bool,
    repository: &str,
    image: Sha256Digest,
) -> Rule {
    let reviewer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let builder = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let actor = identity(name);
    let review = review_repository(name, repository, image);
    let pod = review.pointer("/request/object").unwrap();
    let document = canonical_bytes_of(&json!({
        "metadata":{"spec_version":"1.1.0"},
        "components":[{"bom_ref":"one","component_type":"agent","properties":{
            "tatarusgate.workload_spiffe_id":actor,"tatarusgate.image_digest":image.to_prefixed()}}],
        "dependencies":[]
    })).unwrap();
    let inv_statement = json!({
        "_type":"https://in-toto.io/Statement/v1",
        "predicateType":"https://github.com/Hunzee-VC/Nexus-Symbiote/attestation/inventory/v1",
        "subject":[{"name":"inventory.json","digest":{"sha256":sha256(&document).to_hex()}}],
        "predicate":{
            "version":"1","purpose":"reviewed","signed_at":now.to_rfc3339(),
            "subject_format":"nexus-symbiote-aibom","spec_version":"1.1.0",
            "content_profile":"nexus-symbiote/inventory-content/v1",
            "content_digest":sha256(&document).to_prefixed(),"source_revision":REVISION
        }
    });
    let trust = inventory::InventoryPin {
        tenant: tenant(),
        trust_domain: trust_domain(),
        signer: signing_pin(&reviewer, now),
        max_age: TTL,
        reviewed_revision: Some(REVISION.into()),
    };
    let signed = sign(inventory::PAYLOAD_TYPE, &inv_statement, &reviewer);
    let compiled =
        inventory::compile(&document, &signed, "inventory.json", &tenant(), &trust, now).unwrap();
    let source = "git+https://fixture.test/apps.git@refs/heads/main";
    let materials = "git+https://fixture.test/apps.git";
    let provenance = json!({
        "_type":"https://in-toto.io/Statement/v0.1",
        "predicateType":"https://slsa.dev/provenance/v0.2",
        "subject":[{"name":repository,"digest":{"sha256":image.to_hex()}}],
        "predicate":{"builder":{"id":"fixture-builder"},"buildType":"fixture-build",
            "invocation":{"configSource":{"uri":if wrong_source {"https://fixture.test/unreviewed"} else {source},"digest":{"sha1":REVISION}}},
            "materials":[{"uri":materials,"digest":{"sha1":REVISION}}]}
    });
    Rule {
        registry_version: 1,
        namespace: tenant(),
        service_account: name.into(),
        publisher: PUBLISHER.into(),
        identity: actor,
        image_name: repository.into(),
        image_digest: image,
        template_digest: tatarus_governance::admission::pod_template_digest(
            &canonical_bytes_of(pod).unwrap(),
        )
        .unwrap(),
        minimum_level: BuildLevel::Two,
        inventory: Arc::new(compiled),
        provenance: sign(inventory::PAYLOAD_TYPE, &provenance, &builder),
        builder: BuilderPin {
            tenant: tenant(),
            signer: signing_pin(&builder, now),
            builder_id: "fixture-builder".into(),
            build_type: "fixture-build".into(),
            source: source.into(),
            revision: REVISION.into(),
            source_material: materials.into(),
            certified_level: BuildLevel::Two,
        },
        discovery_scope: discovery_scope(),
        discovery_generation: 2,
    }
}

async fn database_client(
    source: Arc<IdentitySource>,
    database: &Database,
    role: &str,
) -> tokio_postgres::Client {
    let tls = client_config(source, ExpectedServer::Exact(identity("postgres"))).unwrap();
    let (socket, _) = tls
        .connect_with_alpn(
            TcpStream::connect(database.address).await.unwrap(),
            b"postgresql",
        )
        .await
        .unwrap();
    let (client, connection) = Config::new()
        .dbname(DATABASE)
        .user(role)
        .ssl_mode(SslMode::Disable)
        .connect_raw(socket, NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _result = connection.await;
    });
    client
}

fn review(name: &str) -> Value {
    review_image(name, sha256(name.as_bytes()))
}

fn review_image(name: &str, image: Sha256Digest) -> Value {
    review_repository(name, IMAGE, image)
}

fn review_repository(name: &str, repository: &str, image: Sha256Digest) -> Value {
    json!({
        "apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
            "uid":"evidence-1","operation":"CREATE","namespace":"finance",
            "kind":{"group":"","version":"v1","kind":"Pod"},
            "resource":{"group":"","version":"v1","resource":"pods"},
            "userInfo":{"username":PUBLISHER},
            "object":{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"finance",
                      "labels":{"profile":"approved"},"annotations":{"revision":"reviewed"}},
                      "spec":{"serviceAccountName":name,"terminationGracePeriodSeconds":30,"containers":[
                         {"name":"worker","image":format!("{repository}@sha256:{}",image.to_hex())}
                      ]}}
        }
    })
}

async fn post(
    client: &Client,
    destination: &Destination,
    path: &str,
    data: Vec<u8>,
) -> (StatusCode, Bytes) {
    let response = client
        .send(
            destination,
            Request::post(path)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(data)))
                .unwrap(),
            PATIENCE,
        )
        .await
        .unwrap();
    (
        response.status(),
        read_limited(response.into_body(), 4096).await.unwrap(),
    )
}

fn scanner_report(sequence: u64, exit_code: u8, now: UnixMillis, name: &str) -> Report {
    Report {
        tenant: tenant(),
        scope: discovery_scope(),
        inventory_generation: 2,
        sequence,
        issued_at: now,
        exit_code,
        findings: vec![Finding {
            finding_id: ScopeName::parse(name).unwrap(),
            in_inventory: false,
            inside_mesh: true,
            classified: true,
            mesh_attested_id: identity(name).as_str().to_owned(),
            description: "controlled fixture".into(),
        }],
    }
}

struct TestMesh {
    sampled_at: UnixMillis,
    unavailable: Arc<AtomicBool>,
}

impl MeshSource for TestMesh {
    async fn load(
        &self,
        tenant: &Namespace,
        scope: &ScopeName,
    ) -> Result<MeshEvidence, LedgerError> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(LedgerError::Unavailable);
        }
        assert_eq!(tenant.as_str(), "finance");
        assert_eq!(scope, &discovery_scope());
        Ok(MeshEvidence {
            tenant: tenant.clone(),
            scope: scope.clone(),
            generation: 2,
            sampled_at: self.sampled_at,
            approved: BTreeMap::new(),
            platform: BTreeSet::new(),
            mesh: BTreeSet::from([identity("alpha"), identity("delta")]),
            backend_count: 100,
        })
    }
}

fn tls_policy() -> ServerTlsPolicy {
    ServerTlsPolicy {
        allowed_trust_domains: BTreeSet::from([trust_domain()]),
        require_pod_uid: false,
    }
}

fn assert_decision((status, body): (StatusCode, Bytes), allowed: bool) {
    assert_eq!(status, StatusCode::OK);
    let reply: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(reply.pointer("/response/allowed"), Some(&json!(allowed)));
}

#[path = "admission/sandbox.rs"]
mod sandbox;

#[tokio::test]
async fn promotion_refuses_invalid_enrollment_and_times_out_a_stalled_reader() {
    struct Stalled;
    impl HoldReader for Stalled {
        async fn admission_state(
            &self,
            _: &Rule,
            _: UnixMillis,
        ) -> Result<discovery::AdmissionState, LedgerError> {
            std::future::pending().await
        }
    }
    let restore = |rule| Webhook::new(identity("api-server"), vec![rule], Stalled, SystemClock);
    let current = release_rule("delta", SystemClock.now(), false);
    let mut invalid = current.clone();
    invalid.registry_version = 0;
    assert!(restore(invalid).is_err());
    let mut invalid = current.clone();
    invalid.identity = SpiffeId::parse("spiffe://discovery.test/ns/research/sa/delta").unwrap();
    assert!(restore(invalid).is_err());
    let mut invalid = current.clone();
    invalid.service_account = "other".into();
    assert!(restore(invalid).is_err());

    let webhook = restore(current.clone()).unwrap();
    let mut next = current.clone();
    next.registry_version = 2;
    let result = tokio::time::timeout(PATIENCE, webhook.promote(1, current.template_digest, next))
        .await
        .unwrap();
    assert!(matches!(result, Err(LedgerError::Unavailable)));
}

async fn check_promotion_guards(
    webhook: &Webhook<Arc<PostgresAdmission>, SystemClock>,
    database: &Database,
    previous: &Rule,
    next: &Rule,
    mut alpha: Rule,
) {
    let promote = |rule| webhook.promote(1, previous.template_digest, rule);
    alpha.registry_version = 2;
    assert!(
        webhook
            .promote(1, alpha.template_digest, alpha)
            .await
            .is_err()
    );
    assert!(
        webhook
            .promote(1, next.template_digest, next.clone())
            .await
            .is_err()
    );

    // A different scope has its own positive result. Selecting it must fail
    // even though that row would independently authorize the same generation.
    database.sql(DATABASE, "INSERT INTO tatarus_discovery.scope
        (tenant, scope, scanner, generation, backend_count, mode, last_sequence, last_seen, complete_generation)
        SELECT tenant, 'cluster:south', scanner, generation, backend_count, mode, last_sequence, last_seen, complete_generation
        FROM tatarus_discovery.scope WHERE scope = 'cluster:north'");
    let mut wrong = next.clone();
    wrong.discovery_scope = ScopeName::parse("cluster:south").unwrap();
    assert!(promote(wrong).await.is_err());
    let mut wrong = next.clone();
    wrong.namespace = Namespace::parse("research").unwrap();
    assert!(promote(wrong).await.is_err());
    let mut wrong = next.clone();
    wrong.discovery_generation = 1;
    assert!(matches!(
        promote(wrong).await,
        Err(LedgerError::Unavailable)
    ));
    let mut wrong = next.clone();
    wrong.image_digest = previous.image_digest;
    assert!(promote(wrong).await.is_err());
    let mut wrong = next.clone();
    wrong.minimum_level = BuildLevel::One;
    assert!(promote(wrong).await.is_err());
    let mut wrong = next.clone();
    wrong.publisher = "system:serviceaccount:finance:other".into();
    assert!(promote(wrong).await.is_err());
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET mode = 'audit' WHERE scope = 'cluster:north'",
    );
    assert!(promote(next.clone()).await.is_err());
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET mode = 'enforce' WHERE scope = 'cluster:north'",
    );
    database.sql(
        DATABASE,
        "REVOKE SELECT ON tatarus_discovery.hold FROM tatarus_eraser",
    );
    assert!(matches!(
        promote(next.clone()).await,
        Err(LedgerError::Unavailable)
    ));
    database.sql(
        DATABASE,
        "GRANT SELECT ON tatarus_discovery.hold TO tatarus_eraser",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires PostgreSQL 17+ initdb, pg_ctl and psql on PATH"]
async fn signed_discovery_changes_admission_over_mtls_without_holding_incomplete_findings() {
    let now = SystemClock.now();
    let ca = DevCa::generate(&trust_domain()).unwrap();
    let postgres = ca
        .issue_workload(&identity("postgres"), None, TTL, now)
        .unwrap();
    let database = Database::start(&postgres, &ca, &ca);
    database.sql(DATABASE, POSTGRES_SCHEMA);
    database.sql(DATABASE, "GRANT USAGE ON SCHEMA tatarus_discovery TO tatarus_writer;
        GRANT SELECT ON tatarus_discovery.scope TO tatarus_writer;
        GRANT UPDATE (last_sequence, last_seen, frozen, complete_generation) ON tatarus_discovery.scope TO tatarus_writer;
        GRANT SELECT, INSERT ON tatarus_discovery.hold TO tatarus_writer;
        INSERT INTO tatarus_discovery.scope (tenant, scope, scanner, generation, backend_count, mode)
        VALUES ('finance', 'cluster:north', 'spiffe://discovery.test/ns/finance/sa/scanner', 2, 100, 'enforce')");
    let db_client = m_tls(&ca, &identity("database-client"), now);
    assert!(
        PostgresAdmission::attach(
            database_client(db_client.clone(), &database, WRITER).await,
            DATABASE
        )
        .await
        .is_err()
    );
    let writer = PostgresLedger::attach(
        database_client(db_client.clone(), &database, WRITER).await,
        DATABASE,
    )
    .await
    .unwrap();

    let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let pin = ScannerPin {
        identity: identity("scanner"),
        scope: discovery_scope(),
        signer: signing_pin(&signer, now),
    };
    let unavailable = Arc::new(AtomicBool::new(true));
    let ingress = Arc::new(
        Findings::new(
            writer,
            pin,
            TestMesh {
                sampled_at: now,
                unavailable: unavailable.clone(),
            },
            SystemClock,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let findings = Destination {
        address: listener.local_addr().unwrap().into(),
        expected: ExpectedServer::Exact(identity("findings")),
    };
    let (stop_scanner, shutdown) = oneshot::channel::<()>();
    let tls = server_config(m_tls(&ca, &identity("findings"), now), tls_policy()).unwrap();
    let scanner_handle = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |request, peer| {
            let ingress = ingress.clone();
            async move { ingress.handle(request, &peer).await }
        },
        async {
            let _shutdown = shutdown.await;
        },
    ));
    let good = Client::new(m_tls(&ca, &identity("scanner"), now));
    let wrong = Client::new(m_tls(&ca, &identity("wrong-scanner"), now));
    let path = "/v1/findings";
    let report = sign(
        discovery::PAYLOAD_TYPE,
        &scanner_report(3, 2, now, "alpha"),
        &signer,
    );
    assert_eq!(
        post(&wrong, &findings, path, report.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let unsigned = canonical_bytes_of(&scanner_report(3, 2, now, "alpha")).unwrap();
    assert_eq!(
        post(&good, &findings, path, unsigned).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&good, &findings, path, report.clone()).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Use the fixture's second certificate-mapped login as a SELECT-only
    // reader. The scanner retains its separate column-scoped writer session.
    database.sql(
        DATABASE,
        "CREATE ROLE tatarus_eraser LOGIN;
        GRANT USAGE ON SCHEMA tatarus_discovery TO tatarus_eraser;
        GRANT SELECT ON tatarus_discovery.scope, tatarus_discovery.hold TO tatarus_eraser;
        ALTER ROLE tatarus_eraser SET default_transaction_read_only = on",
    );
    let reader = Arc::new(
        PostgresAdmission::attach(
            database_client(db_client, &database, "tatarus_eraser").await,
            DATABASE,
        )
        .await
        .unwrap(),
    );
    assert!(
        Webhook::new(
            identity("api-server"),
            vec![release_rule("delta", now, true)],
            reader.clone(),
            SystemClock
        )
        .is_err()
    );
    let mut previous = release_rule("delta", now, false);
    previous.discovery_generation = 1;
    let alpha = release_rule("alpha", now, false);
    let (pilot, pilot_request) = sandbox::fixture("pilot", now);
    let webhook = Arc::new(
        Webhook::with_sandboxes(
            identity("api-server"),
            vec![alpha.clone(), previous.clone()],
            vec![pilot],
            reader.clone(),
            SystemClock,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = Destination {
        address: listener.local_addr().unwrap().into(),
        expected: ExpectedServer::Exact(identity("admission")),
    };
    let (stop, shutdown) = oneshot::channel::<()>();
    let tls = server_config(m_tls(&ca, &identity("admission"), now), tls_policy()).unwrap();
    let serving = webhook.clone();
    let handle = tokio::spawn(serve(
        listener,
        tls,
        ServerLimits::default(),
        move |request, peer| {
            let webhook = serving.clone();
            async move { webhook.handle(request, &peer).await }
        },
        async {
            let _shutdown = shutdown.await;
        },
    ));
    let api = Client::new(m_tls(&ca, &identity("api-server"), now));
    let admission_path = "/admit/pods";
    let submit = |request| {
        post(
            &api,
            &destination,
            admission_path,
            canonical_bytes_of(&request).unwrap(),
        )
    };

    assert_decision(submit(pilot_request.clone()).await, true);
    database.sql(
        DATABASE,
        "REVOKE SELECT ON tatarus_discovery.hold FROM tatarus_eraser",
    );
    assert_eq!(
        submit(pilot_request.clone()).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    database.sql(
        DATABASE,
        "GRANT SELECT ON tatarus_discovery.hold TO tatarus_eraser",
    );
    assert_decision(submit(pilot_request).await, true);

    let mut next = release_for_image("delta", now, false, sha256(b"delta-v2"));
    next.registry_version = 2;
    let promote = |rule| webhook.promote(1, previous.template_digest, rule);
    assert!(promote(next.clone()).await.is_err());
    unavailable.store(false, Ordering::SeqCst);
    for (sequence, exit_code, generation) in [(1, 1, 2), (2, 0, 1)] {
        let mut observed = scanner_report(sequence, exit_code, now, "alpha");
        observed.findings.clear();
        observed.inventory_generation = generation;
        let signed = sign(discovery::PAYLOAD_TYPE, &observed, &signer);
        assert_eq!(
            post(&good, &findings, path, signed).await.0,
            StatusCode::NO_CONTENT
        );
        let unopened = database.sql(
            DATABASE,
            "SELECT complete_generation IS NULL FROM tatarus_discovery.scope WHERE generation = 2",
        );
        assert_eq!(unopened.trim(), "t");
        assert!(promote(next.clone()).await.is_err());
    }
    assert_eq!(
        post(&good, &findings, path, report.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    let complete = database.sql(
        DATABASE,
        "SELECT complete_generation FROM tatarus_discovery.scope WHERE generation = 2",
    );
    assert_eq!(complete.trim(), "2");
    assert_eq!(
        post(&good, &findings, path, report).await.0,
        StatusCode::FORBIDDEN
    );
    check_promotion_guards(&webhook, &database, &previous, &next, alpha).await;
    let mut other = release_for_image("delta", now, false, sha256(b"delta-v2-other"));
    other.registry_version = 2;
    let (first, second) = tokio::join!(promote(next.clone()), promote(other.clone()));
    assert_ne!(first.is_ok(), second.is_ok());
    if second.is_ok() {
        std::mem::swap(&mut next, &mut other);
    }
    promote(next.clone()).await.unwrap();
    assert!(promote(other.clone()).await.is_err());
    assert_decision(submit(review_image("delta", next.image_digest)).await, true);
    assert_decision(
        submit(review_image("delta", other.image_digest)).await,
        false,
    );
    assert_decision(submit(review("delta")).await, false);

    let mut restored = previous.clone();
    restored.registry_version = 3;
    restored.discovery_generation = 2;
    let restore = || webhook.promote(2, next.template_digest, restored.clone());
    for (sequence, exit_code) in [(4, 1), (5, 0)] {
        let mut observed = scanner_report(sequence, exit_code, now, "delta");
        observed.findings.clear();
        let signed = sign(discovery::PAYLOAD_TYPE, &observed, &signer);
        assert_eq!(
            post(&good, &findings, path, signed).await.0,
            StatusCode::NO_CONTENT
        );
        let complete = database.sql(
            DATABASE,
            "SELECT complete_generation IS NOT NULL FROM tatarus_discovery.scope WHERE scope = 'cluster:north'",
        );
        assert_eq!(complete.trim(), if exit_code == 0 { "t" } else { "f" });
        if exit_code == 1 {
            assert!(restore().await.is_err());
            assert_decision(submit(review_image("delta", next.image_digest)).await, true);
        }
    }
    restore().await.unwrap();
    assert_decision(submit(review("delta")).await, true);
    // The first template is live again. Its old Registry version cannot
    // authorize a later update even when the digest matches.
    let mut later = next.clone();
    later.registry_version = 4;
    assert!(promote(later.clone()).await.is_err());
    assert!(
        webhook
            .promote(3, restored.template_digest, next.clone())
            .await
            .is_err()
    );
    let advance = || webhook.promote(3, restored.template_digest, later.clone());
    let incomplete = sign(
        discovery::PAYLOAD_TYPE,
        &scanner_report(6, 3, now, "delta"),
        &signer,
    );
    assert_eq!(
        post(&good, &findings, path, incomplete).await.0,
        StatusCode::NO_CONTENT
    );
    assert!(advance().await.is_err());
    let mut clean = scanner_report(7, 0, now, "delta");
    clean.findings.clear();
    let signed = sign(discovery::PAYLOAD_TYPE, &clean, &signer);
    assert_eq!(
        post(&good, &findings, path, signed).await.0,
        StatusCode::NO_CONTENT
    );
    assert!(advance().await.is_err());
    assert_decision(
        submit(review_image("delta", later.image_digest)).await,
        false,
    );
    let holds = database.sql(DATABASE, "SELECT identity FROM tatarus_discovery.hold");
    assert_eq!(holds.trim(), identity("alpha").as_str());
    stop_scanner.send(()).unwrap();
    scanner_handle.await.unwrap();

    let state = reader
        .state(
            &tenant(),
            &discovery_scope(),
            2,
            &identity("delta"),
            SystemClock.now(),
        )
        .await
        .unwrap();
    assert!(!state.held);
    assert!(!state.promotions_open);

    for (name, allowed) in [("alpha", false), ("delta", true), ("unreviewed", false)] {
        let (status, body) = submit(review(name)).await;
        assert_eq!(status, StatusCode::OK);
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply.pointer("/response/uid"), Some(&json!("evidence-1")));
        assert_eq!(reply.pointer("/response/allowed"), Some(&json!(allowed)));
        if name == "alpha" {
            assert_eq!(
                reply.pointer("/response/status/reason"),
                Some(&json!("DiscoveryHold"))
            );
        }
    }
    for (field, value) in [
        (
            "/request/userInfo/username",
            json!("system:serviceaccount:finance:wrong"),
        ),
        (
            "/request/object/spec/containers/0/image",
            json!("images.fixture.test/apps/worker:latest"),
        ),
        ("/request/object/metadata/namespace", json!("research")),
        ("/request/object/metadata/labels/profile", json!("changed")),
        (
            "/request/object/metadata/annotations/revision",
            json!("changed"),
        ),
        (
            "/request/object/spec/terminationGracePeriodSeconds",
            json!(31),
        ),
    ] {
        let mut substituted = review("delta");
        *substituted.pointer_mut(field).unwrap() = value;
        let (status, body) = submit(substituted).await;
        assert_eq!(status, StatusCode::OK);
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply.pointer("/response/allowed"), Some(&json!(false)));
    }
    assert_eq!(
        post(
            &wrong,
            &destination,
            admission_path,
            canonical_bytes_of(&review("delta")).unwrap()
        )
        .await
        .0,
        StatusCode::FORBIDDEN,
    );
    qualify_kube_apiserver(&database, &ca, reader.clone()).await;
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET generation = 3",
    );
    assert_eq!(
        submit(review("delta")).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    stop.send(()).unwrap();
    handle.await.unwrap();
    mesh::exercise(&database, &ca, reader).await;
}

async fn qualify_kube_apiserver(database: &Database, ca: &DevCa, reader: Arc<PostgresAdmission>) {
    use kubernetes::Kube;
    use std::time::Instant;
    use tatarus_governance::admission::pod_template_digest;

    if std::env::var_os("TATARUS_KUBE_FIXTURES").is_none() {
        return;
    }
    let now = SystemClock.now();
    let address = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = address.local_addr().unwrap().port();
    let mut template = LeafTemplate::workload(&identity("admission"), None, TTL, now);
    template.dns_names.push("localhost".into());
    let cert = ca.issue_unchecked(&template).unwrap();
    let kube_client = ca
        .issue_workload(&identity("api-server"), None, TTL, now)
        .unwrap();
    let kube = Kube::from_environment(ca, &cert, &kube_client, port, PUBLISHER).unwrap();
    let endpoint = "/api/v1/namespaces/finance/pods";

    let mut rules = Vec::new();
    let mut pods = BTreeMap::new();
    for name in ["alpha", "delta"] {
        let mut pod = review(name).pointer("/request/object").unwrap().clone();
        pod.pointer_mut("/metadata")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("name".into(), json!(name));
        pod.pointer_mut("/spec")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("automountServiceAccountToken".into(), json!(false));
        let normalized = kube.assert_status(&format!("{endpoint}?dryRun=All"), Some(&pod), 201);
        let mut rule = release_rule(name, now, false);
        rule.template_digest = pod_template_digest(&normalized).unwrap();
        rules.push(rule);
        pods.insert(name, pod);
    }

    let delta = pods.get("delta").unwrap();
    let mut substituted = delta.clone();
    *substituted
        .pointer_mut("/spec/terminationGracePeriodSeconds")
        .unwrap() = json!(31);
    let dry_run = format!("{endpoint}?dryRun=All");
    let normalized = kube.assert_status(&dry_run, Some(&substituted), 201);
    let mut next = rules
        .iter()
        .find(|r| r.service_account == "delta")
        .unwrap()
        .clone();
    let expected = next.template_digest;
    next.template_digest = pod_template_digest(&normalized).unwrap();
    assert_ne!(expected, next.template_digest);
    next.registry_version = 2;
    let webhook =
        Arc::new(Webhook::new(identity("api-server"), rules, reader, SystemClock).unwrap());
    assert!(webhook.promote(1, expected, next).await.is_err());
    let identity = IdentitySource::fixed(
        WorkloadIdentity::from_pem(
            cert.cert_chain_pem().as_bytes(),
            cert.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap(),
        Arc::new(SystemClock),
    );
    let tls = server_config(identity, tls_policy()).unwrap();
    let (stop, shutdown) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve(
        address,
        tls,
        ServerLimits::default(),
        move |request, peer| {
            let webhook = webhook.clone();
            async move { webhook.handle(request, &peer).await }
        },
        async {
            let _shutdown = shutdown.await;
        },
    ));
    kube.register(port);

    let alpha = pods.get("alpha").unwrap();
    let start = Instant::now();
    loop {
        let (status, response) = kube.call(&dry_run, Some(alpha));
        if status == 403 && String::from_utf8_lossy(&response).contains("DiscoveryHold") {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(25),
            "webhook never applied the hold: {status} {}",
            String::from_utf8_lossy(&response)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let denial = kube.assert_status(endpoint, Some(alpha), 403);
    assert!(String::from_utf8_lossy(&denial).contains("DiscoveryHold"));
    kube.assert_status(&format!("{endpoint}/alpha"), None, 404);
    kube.assert_status(endpoint, Some(&substituted), 403);
    kube.assert_status(&format!("{endpoint}/delta"), None, 404);
    kube.assert_status(endpoint, Some(delta), 201);

    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET generation = 3",
    );
    let mut unavailable = delta.clone();
    *unavailable.pointer_mut("/metadata/name").unwrap() = json!("outage");
    kube.assert_status(endpoint, Some(&unavailable), 500);
    kube.assert_status(&format!("{endpoint}/outage"), None, 404);
    database.sql(
        DATABASE,
        "UPDATE tatarus_discovery.scope SET generation = 2",
    );
    stop.send(()).unwrap();
    handle.await.unwrap();
}
