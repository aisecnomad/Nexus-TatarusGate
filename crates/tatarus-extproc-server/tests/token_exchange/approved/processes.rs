//! Isolated engineering test. The supervisor, gateway and token endpoint are
//! hosted by the test process. Stock Envoy, the actual connector and its
//! durable backend each run in a separate process. All use the same OS user
//! and disposable credentials. This is neither a human approval nor a claim
//! about deployment isolation, hardware custody or production readiness.

use super::*;
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use tatarus_connector::uds::{BackendCredential, UdsBackend};
use tatarus_core::SystemClock;
use tatarus_net::PeerCredPolicy;

struct Service(Child);

impl Service {
    fn running(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "service exited early");
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        // Also reap on a failed assertion. An abrupt backend stop exercises
        // durability without a graceful flush or clean shutdown.
        let _killed = self.0.kill();
        let _status = self.0.wait();
    }
}

fn command(dir: &Path) -> Command {
    let mut command = Command::new(dir.join("tatarus-connector"));
    command
        .current_dir(dir)
        .env_clear()
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    command
}

fn stage(dir: &Path, pilot: &Pilot) -> BackendCredential {
    let source = std::env::var_os("TATARUS_CONNECTOR_BIN").expect("set TATARUS_CONNECTOR_BIN");
    let digest = std::env::var("TATARUS_CONNECTOR_SHA256").expect("pin TATARUS_CONNECTOR_SHA256");
    let binary = fs::read(source).unwrap();
    assert_eq!(sha256(&binary).to_hex(), digest);
    let program = dir.join("tatarus-connector");
    fs::write(&program, binary).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o500)).unwrap();

    let world = &pilot.world;
    let _identity = live::identity(
        world,
        &pilot.ca,
        dir,
        "connector",
        &common::deployment::connector(),
        None,
    );
    let catalog = tatarus_token_service::sign_minimal_entry_catalog(
        &common::deployment::catalog_document(),
        &world.roots,
        &[&world.reviewer_a, &world.reviewer_b],
        2,
        world.now,
    )
    .unwrap();
    fs::write(dir.join("ca.pem"), pilot.ca.bundle_pem()).unwrap();
    fs::write(dir.join("roots.json"), &world.roots_bytes).unwrap();
    fs::write(dir.join("catalog.json"), catalog).unwrap();
    let trust = pilot.deployment.trust();
    let versions = decision_versions(trust.registry.version());
    fs::write(
        dir.join("working.json"),
        canonical_bytes_of(&trust.working_certificates).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("versions.json"),
        canonical_bytes_of(&serde_json::json!({
            "registry_version": versions.registry_version,
            "policy_bundle_versions": versions.policy_bundle_versions,
        }))
        .unwrap(),
    )
    .unwrap();

    let secret = b64url_encode(&random_array::<32>().unwrap());
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("credential"))
        .unwrap()
        .write_all(secret.as_bytes())
        .unwrap();
    BackendCredential::parse(&secret).unwrap()
}

async fn backend(
    dir: &Path,
    socket: &str,
    files: &super::super::store::Files,
    key: BackendCredential,
) -> (Service, UdsBackend) {
    let path = dir.join(socket);
    let mut cmd = command(dir);
    cmd.args(["backend", "--credential", "credential", "--socket"])
        .arg(&path)
        .arg("--state-dir")
        .arg(files.state_dir());
    let mut service = Service(live::spawn_written(&mut cmd).await);
    assert!(
        common::envoy::eventually(|| {
            service.running();
            path.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
        })
        .await
    );
    let client = UdsBackend::new(path, PeerCredPolicy::current_process().unwrap(), key);
    (service, client)
}

async fn connector(
    dir: &Path,
    world: &World,
    source: Arc<IdentitySource>,
    task: &Path,
    listener: TcpListener,
) -> Service {
    let addr = listener.local_addr().unwrap();
    let mut cmd = command(dir);
    cmd.args([
        "serve",
        "--listen",
        &addr.to_string(),
        "--certificate-chain",
        "connector.pem",
        "--private-key",
        "connector.key",
        "--trust-bundle",
        "ca.pem",
        "--trust-domain",
        DOMAIN,
        "--resource",
        CONNECTOR_RESOURCE,
        "--issuer",
        issuer().as_str(),
        "--token-service",
        token_service_id().as_str(),
        "--trust-roots",
        "roots.json",
        "--trust-roots-sha256",
        &sha256(&world.roots_bytes).to_hex(),
        "--entry-catalog",
        "catalog.json",
        "--decision-versions",
        "versions.json",
        "--working-certificates",
        "working.json",
        "--backend-credential",
        "credential",
        "--backend-socket",
    ])
    .arg(dir.join("records.sock"))
    .arg("--annotation-task")
    .arg(task);
    drop(listener);
    let mut server = Service(live::spawn_written(&mut cmd).await);
    live::listener_tls_ready(
        &mut server.0,
        addr.port(),
        source,
        common::deployment::connector(),
    )
    .await;
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires pinned TATARUS_ENVOY_BIN, TATARUS_CONNECTOR_BIN and TATARUS_CONNECTOR_SHA256"]
async fn approved_write_survives_a_backend_process_restart() {
    let proxy = private_dir();
    let services = private_dir();
    let dir = services.path();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // The packaged services use SystemClock. Issue fresh, short-lived inputs
    // rather than changing the system clock or relaxing expiry checks.
    let pilot = Box::pin(Pilot::with_handoff(
        Some((proxy.path(), port)),
        false,
        |_| {},
        false,
        SystemClock.now(),
    ))
    .await;
    let key = stage(dir, &pilot);
    let world = &pilot.world;
    fs::write(proxy.path().join("ca.pem"), pilot.ca.bundle_pem()).unwrap();
    let _proxy = live::identity(
        world,
        &pilot.ca,
        proxy.path(),
        "envoy",
        &common::envoy::envoy(),
        None,
    );
    // Stop the seed store and discard the fixture connector before admitting
    // traffic. Only the two independent services can handle the annotation.
    drop(pilot.connector);
    let files = pilot.store.stop().await;
    let (mut store, reader) = backend(dir, "records.sock", &files, key.clone()).await;
    let id = RecordId::parse(RECORD).unwrap();
    let before = reader.read(&id).await.unwrap();
    assert!(before.notes.is_empty());
    let mut server = connector(
        dir,
        world,
        pilot.source.clone(),
        pilot.task.path(),
        listener,
    )
    .await;
    let gateway_thumbprint = *pilot.source.current().certificate_thumbprint();
    let harness = Harness::start_gateway_as(
        pilot.deployment,
        pilot.ca,
        world.clock.clone(),
        pilot.source,
        |settings| settings,
    )
    .await;
    let (envoy, destination) = live::start(
        proxy.path(),
        harness.addr.port(),
        port,
        pilot.workload.clone(),
    )
    .await;
    let client = tatarus_net::Client::new(pilot.workload);
    let session = gateway_session(&client, &destination, &pilot.root.compact_jws).await;
    let call = || request_in(&session, &pilot.body, &pilot.root.compact_jws);
    // The signing fixture advances its own minimum reading interval. Wait
    // for that instant before presenting the token to a wall-clock peer.
    let ready = world.clock.now();
    tokio::time::sleep(ready.since(SystemClock.now())).await;
    world.renew_heartbeat();
    let result = client.send(&destination, call(), GENEROUS).await.unwrap();
    assert_eq!(result.status(), http::StatusCode::OK);
    let payload = result.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(json["result"]["structuredContent"]["replayed"], false);
    let retry = client.send(&destination, call(), GENEROUS).await.unwrap();
    let status = retry.status();
    let retry = retry.into_body().collect().await.unwrap().to_bytes();
    let refused: serde_json::Value = serde_json::from_slice(&retry).unwrap();
    assert_eq!(
        (
            status.as_u16(),
            refused["error"]["data"]["stage"].as_str(),
            refused["error"]["data"]["reason"].as_str()
        ),
        (403, Some("gate5"), Some("policy_error"))
    );
    drop(client);
    drop(envoy);
    harness.stop().await;
    pilot.tokens.stop().await;
    server.running();
    drop(server);
    let sorted = world.replicas.sorted(&world.pki.roots);
    let operation = &sorted.intents[0].statement().operation_id;
    let effect = reader.commit(operation).await.unwrap();
    assert_eq!(
        effect.evidence.expected_preview,
        before.preview_digest().unwrap()
    );
    let after = reader.read(&id).await.unwrap();
    assert_eq!(after.notes.as_slice(), std::slice::from_ref(&effect.note));
    store.running();
    drop(store);
    let (restart, reader) = backend(dir, "restart.sock", &files, key).await;
    assert_eq!(reader.read(&id).await.unwrap(), after);
    assert_eq!(reader.commit(operation).await.unwrap(), effect);
    drop(restart);

    let restored = files.reopen().await;
    let commit = verify_commit(world, &restored, &pilot.body, pilot.grant, pilot.approval);
    assert_eq!(commit, effect);
    // The backend stamps arrivals independently of the gateway WAL. Require
    // one exact match after the abrupt restart, including the mTLS caller.
    let history = restored.arrivals().unwrap();
    let [entry] = history.as_slice() else {
        panic!("expected one backend arrival after replay and recovery");
    };
    let arrival = &entry.record;
    assert_eq!(arrival.kind, tatarus_connector::ArrivalKind::Annotation);
    assert_eq!(arrival.record, commit.record);
    let origin = &arrival.attribution;
    assert_eq!(origin.operation, commit.evidence.operation);
    assert_eq!(origin.request_digest, commit.evidence.request_digest);
    assert_eq!(origin.txn, pilot.root.claims.txn);
    assert_eq!(origin.audience.as_str(), CONNECTOR_RESOURCE);
    assert_eq!(origin.gateway, engine());
    assert_eq!(origin.gateway_pod, Some(pod(GATEWAY_POD)));
    assert_eq!(origin.gateway_thumbprint, gateway_thumbprint);
    drop(restored);
    world.replicas.verify_recovery(2).await;
    verify_retraction(&files, commit, after).await;
    assert_eq!(files.reopen().await.arrivals().unwrap(), history);
}
