//! The connector's binary as the Helm chart runs it: `serve` with
//! `--token-service-address`, and the record store in a process of its own.
//!
//! The Token Service replaces its signing key every six hours and at each
//! start. The connector has to follow it, or it refuses every credential that
//! the new key signed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::{GATEWAY_POD, OTHER_POD, World, domain, get_record, mcp, pod};
use http::header::CONTENT_TYPE;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use tatarus_core::{Clock as _, SpiffeId, SystemClock, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, sha256};
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, ServerLimits, ServerTlsPolicy, serve,
    server_config,
};
use tatarus_token_api::wire::{KEYS_PATH, KeysBody};
use tatarus_token_service::TokenService;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStderr, Command};

const RECORD: &str = "inv-2026-001";
const PATIENCE: Duration = Duration::from_secs(30);
/// Where nothing listens: a port that only root can bind.
const NOWHERE: &str = "127.0.0.1:1";

/// A little before the real time, so that what is signed now is already valid.
fn just_now() -> UnixMillis {
    SystemClock.now().minus(Duration::from_secs(10))
}

/// The Token Service's key route over mutual TLS. Whom the real one answers is
/// tested in `tatarus-tokend`.
struct KeyRoute {
    address: String,
    published: Arc<Mutex<Vec<Envelope>>>,
    asked_by: Arc<Mutex<BTreeSet<SpiffeId>>>,
}

impl KeyRoute {
    async fn start(world: &World) -> Self {
        let published: Arc<Mutex<Vec<Envelope>>> = Arc::default();
        let asked_by: Arc<Mutex<BTreeSet<SpiffeId>>> = Arc::default();
        let tls = server_config(
            world.source(&world.token_service, None),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([domain()]),
                require_pod_uid: true,
            },
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handler = {
            let (published, asked_by) = (Arc::clone(&published), Arc::clone(&asked_by));
            move |request: http::Request<hyper::body::Incoming>,
                  peer: Arc<tatarus_net::PeerIdentity>| {
                assert_eq!(request.method(), Method::GET);
                assert_eq!(request.uri().path(), KEYS_PATH);
                asked_by.lock().unwrap().insert(peer.spiffe_id().clone());
                let body = KeysBody {
                    certificates: published.lock().unwrap().clone(),
                };
                async move {
                    Response::builder()
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                        .unwrap()
                }
            }
        };
        drop(tokio::spawn(serve(
            listener,
            tls,
            ServerLimits::default(),
            handler,
            std::future::pending(),
        )));
        Self {
            address,
            published,
            asked_by,
        }
    }

    fn publish(&self, service: &TokenService) {
        *self.published.lock().unwrap() = service.published_working_certificates().to_vec();
    }
}

/// One process of the binary. It is killed when this is dropped.
struct Process {
    child: Child,
    lines: Lines<BufReader<ChildStderr>>,
}

impl Process {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        Self { child, lines }
    }

    /// Reads the log up to the line that holds `text`, and returns the line.
    async fn wait_for(&mut self, text: &str) -> String {
        tokio::time::timeout(PATIENCE, async {
            let mut said = Vec::new();
            while let Some(line) = self.lines.next_line().await.unwrap() {
                if line.contains(text) {
                    return line;
                }
                said.push(line);
            }
            panic!("the process ended without saying {text:?}: {said:#?}");
        })
        .await
        .unwrap()
    }

    /// Waits for the process to end, and returns whether it succeeded and all
    /// that it said.
    async fn exit(mut self) -> (bool, String) {
        tokio::time::timeout(PATIENCE, async {
            let mut said = String::new();
            while let Some(line) = self.lines.next_line().await.unwrap() {
                said.push_str(&line);
                said.push('\n');
            }
            (self.child.wait().await.unwrap().success(), said)
        })
        .await
        .unwrap()
    }
}

/// A connector's files, as the chart stages them.
struct Files(TempDir);

impl Files {
    /// `staged` holds the working certificates staged for the connector.
    fn new(world: &World, staged: &TokenService) -> Self {
        let files = Self(TempDir::new().unwrap());
        let identity = world
            .ca
            .issue_workload(
                &world.connector,
                Some(&pod(OTHER_POD)),
                Duration::from_secs(3_600),
                world.now,
            )
            .unwrap();
        files.write("tls.crt", identity.cert_chain_pem().as_bytes());
        files.write("tls.key", identity.private_key_pem().as_bytes());
        files.write("ca.crt", world.ca.bundle_pem().as_bytes());
        files.write("trust-roots.json", &world.roots_bytes);
        files.write("catalog.json", &world.catalog_bytes());
        files.write(
            "versions.json",
            br#"{"registry_version":1,"policy_bundle_versions":{"platform":1,"finance":1}}"#,
        );
        files.write(
            "working-certificates.json",
            &serde_json::to_vec(staged.published_working_certificates()).unwrap(),
        );
        files.write(
            "credential",
            b"0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        files.write(
            "records.json",
            format!(r#"[{{"id":"{RECORD}","body":"Invoice","notes":[]}}]"#).as_bytes(),
        );
        files
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.path(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    fn record_store(&self) -> Process {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"));
        command.arg("backend");
        for (flag, file) in [
            ("--socket", "records.sock"),
            ("--credential", "credential"),
            ("--state-dir", "store"),
            ("--seed", "records.json"),
        ] {
            command.arg(flag).arg(self.path(file));
        }
        Process::start(command)
    }

    /// `serve`, which fetches the keys from `token_service` if that is given.
    fn connector(&self, world: &World, token_service: Option<&str>) -> Process {
        Process::start(self.serve(world, token_service))
    }

    fn serve(&self, world: &World, token_service: Option<&str>) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"));
        command.arg("serve").args(["--listen", "127.0.0.1:0"]);
        for (flag, file) in [
            ("--certificate-chain", "tls.crt"),
            ("--private-key", "tls.key"),
            ("--trust-bundle", "ca.crt"),
            ("--trust-roots", "trust-roots.json"),
            ("--entry-catalog", "catalog.json"),
            ("--decision-versions", "versions.json"),
            ("--working-certificates", "working-certificates.json"),
            ("--backend-socket", "records.sock"),
            ("--backend-credential", "credential"),
        ] {
            command.arg(flag).arg(self.path(file));
        }
        command
            .args(["--trust-domain", common::DOMAIN])
            .args(["--resource", common::CONNECTOR_RESOURCE])
            .args(["--issuer", world.issuer.as_str()])
            .args(["--token-service", world.token_service.as_str()])
            .args(["--trust-roots-sha256", &sha256(&world.roots_bytes).to_hex()]);
        if let Some(address) = token_service {
            command.args(["--token-service-address", address]);
        }
        command
    }
}

/// The gateway, which presents the credentials.
struct Gateway {
    client: Client,
    connector: Destination,
}

impl Gateway {
    /// A gateway whose connector logged `serving`.
    fn new(world: &World, serving: &str) -> Self {
        let port = serving.rsplit(':').next().unwrap().parse().unwrap();
        Self {
            client: Client::new(world.source(&world.gateway, Some(&pod(GATEWAY_POD)))),
            connector: Destination {
                address: Address::new("127.0.0.1", port).unwrap(),
                expected: ExpectedServer::Exact(world.connector.clone()),
            },
        }
    }

    async fn read(&self, body: &str, credential: &str) -> (StatusCode, String) {
        let response = self
            .client
            .send(&self.connector, mcp(body, Some(credential)), PATIENCE)
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
}

/// A read, and a credential for it that `service` signs with its present key.
async fn read_by(world: &mut World, service: &mut TokenService, id: u64) -> (String, String) {
    let (gateway, agent) = (world.gateway_peer().await, world.agent_peer().await);
    world.now = just_now();
    let body = get_record(id, RECORD);
    let credential = world
        .bound(service, &gateway, &agent, &body, None)
        .compact_jws;
    (body, credential)
}

#[tokio::test]
async fn the_delegation_check_refuses_hardware_custody_before_contacting_the_service() {
    let mut world = World::new_at(just_now());
    let files = Files::new(&world, &world.token_service());
    let mut roots: tatarus_trust::TrustRootsDocument =
        serde_json::from_slice(&world.roots_bytes).unwrap();
    roots.custody = tatarus_core::KeyCustody::Hardware;
    world.roots_bytes = tatarus_canon::canonical_bytes_of(&roots).unwrap();
    std::fs::write(files.path("trust-roots.json"), &world.roots_bytes).unwrap();
    let mut serve = files.serve(&world, Some(NOWHERE));
    serve.arg("--test-environment-delegation-check");
    let (success, stderr) = Process::start(serve).exit().await;
    assert!(!success);
    assert!(stderr.contains("requires evaluation trust roots"));
    assert!(!stderr.contains("serving"));
    assert!(!stderr.contains("TATARUS_DELEGATION_V1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_opted_in_connector_reports_one_spent_read_without_bearer_material() {
    for enabled in [false, true] {
        let mut world = World::new_at(just_now());
        let mut service = world.token_service();
        let files = Files::new(&world, &service);
        let mut store = files.record_store();
        store.wait_for("record store on").await;
        let mut serve = files.serve(&world, None);
        if enabled {
            serve.arg("--test-environment-delegation-check");
        }
        let mut connector = Process::start(serve);
        let gateway = Gateway::new(&world, &connector.wait_for("serving").await);
        let peer = world.gateway_peer().await;
        let agent = world.agent_peer().await;
        let body = get_record(1, RECORD);
        let issued = world.bound(&mut service, &peer, &agent, &body, None);
        let token = &issued.compact_jws;
        let other = get_record(2, "other-record");
        // The wrong request cannot prime the diagnostic or spend the token.
        assert_eq!(
            gateway.read(&other, token).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(gateway.read(&body, token).await.0, StatusCode::OK);
        assert_eq!(gateway.read(&body, token).await.0, StatusCode::UNAUTHORIZED);
        let (next, credential) = read_by(&mut world, &mut service, 3).await;
        assert_eq!(gateway.read(&next, &credential).await.0, StatusCode::OK);

        connector.child.start_kill().unwrap();
        let (_, stderr) = connector.exit().await;
        assert!(!stderr.contains(token) && !stderr.contains(&credential));
        let lines: Vec<_> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("TATARUS_DELEGATION_V1 "))
            .collect();
        assert_eq!(lines.len(), usize::from(enabled));
        let Some(line) = lines.first() else { continue };
        assert!(line.len() <= 2048);
        let claims = &issued.claims;
        let expected = serde_json::json!({
            "txn_sha256": sha256(claims.txn.as_str().as_bytes()).to_hex(),
            "jti_sha256": sha256(claims.jti.as_str().as_bytes()).to_hex(),
            "caller_key_sha256": peer.certificate_thumbprint().to_hex(),
            "bound_key_sha256": peer.certificate_thumbprint().to_hex(),
            "issuer": world.issuer.as_str(),
            "audience": common::CONNECTOR_RESOURCE,
            "granted_scopes": ["records:read"],
            "issued_ms": UnixMillis::from_secs(claims.iat).as_millis(),
            "expires_ms": UnixMillis::from_secs(claims.exp).as_millis(),
            "checks": {
                "extra_audience": "audience_mismatch",
                "wider_scope": "insufficient_scope",
                "later_expiry": "expired_or_invalid_window",
                "wrong_key": "sender_constraint_mismatch",
            },
        });
        // Never print the received line on mismatch, even in a failing test.
        assert!(serde_json::from_str::<serde_json::Value>(line).ok() == Some(expected));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connector_follows_the_token_services_key_from_its_start_and_through_a_rotation() {
    let mut world = World::new_at(just_now());
    // The Token Service has restarted since the certificates were staged, and
    // signs with a key that the staged file does not hold.
    let files = Files::new(&world, &world.token_service());
    let mut service = world.token_service();
    let keys = KeyRoute::start(&world).await;
    keys.publish(&service);
    let mut store = files.record_store();
    store.wait_for("record store on").await;

    let mut connector = files.connector(&world, Some(&keys.address));
    let gateway = Gateway::new(&world, &connector.wait_for("serving").await);
    let (body, credential) = read_by(&mut world, &mut service, 1).await;
    let (status, record) = gateway.read(&body, &credential).await;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert!(record.contains(RECORD), "{record}");

    // Nobody tells the connector about a rotation. It asks every five seconds.
    service
        .rotate_working_key(SignatureAlgorithm::Es256, &world.km, world.now)
        .unwrap();
    keys.publish(&service);
    let (body, credential) = read_by(&mut world, &mut service, 2).await;
    tokio::time::timeout(PATIENCE, async {
        loop {
            match gateway.read(&body, &credential).await {
                (StatusCode::OK, _) => return,
                (StatusCode::UNAUTHORIZED, _) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                other => panic!("{other:?}"),
            }
        }
    })
    .await
    .expect("the connector never accepted the new key");
    assert_eq!(
        *keys.asked_by.lock().unwrap(),
        BTreeSet::from([world.connector.clone()])
    );
}

/// What a connector that is not told where the Token Service is does instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_an_address_the_connector_knows_only_the_staged_keys() {
    let mut world = World::new_at(just_now());
    let mut staged = world.token_service();
    let mut restarted = world.token_service();
    let files = Files::new(&world, &staged);
    let mut store = files.record_store();
    store.wait_for("record store on").await;

    let mut connector = files.connector(&world, None);
    let gateway = Gateway::new(&world, &connector.wait_for("serving").await);
    let (body, credential) = read_by(&mut world, &mut staged, 1).await;
    let (status, record) = gateway.read(&body, &credential).await;
    assert_eq!(status, StatusCode::OK, "{record}");

    let (body, credential) = read_by(&mut world, &mut restarted, 2).await;
    let (status, refusal) = gateway.read(&body, &credential).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refusal}");
}

/// The staged certificates are no substitute: a connector that cannot learn
/// the current keys does not listen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connector_that_cannot_reach_the_token_service_does_not_start() {
    let world = World::new_at(just_now());
    let files = Files::new(&world, &world.token_service());
    let (succeeded, said) = files.connector(&world, Some(NOWHERE)).exit().await;
    assert!(!succeeded, "{said}");
    assert!(
        said.contains("initial working-certificate refresh"),
        "{said}"
    );
    assert!(!said.contains("serving"), "{said}");
}

/// Spent credentials are remembered by the record store, which outlives a
/// connector. Two connectors here share one credential file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_or_second_connector_refuses_a_spent_read_credential() {
    let mut world = World::new_at(just_now());
    let mut service = world.token_service();
    let files = Files::new(&world, &service);
    let mut store = files.record_store();
    store.wait_for("record store on").await;

    let mut connector = files.connector(&world, None);
    let gateway = Gateway::new(&world, &connector.wait_for("serving").await);
    let (body, credential) = read_by(&mut world, &mut service, 1).await;
    let (status, record) = gateway.read(&body, &credential).await;
    assert_eq!(status, StatusCode::OK, "{record}");
    connector.child.start_kill().unwrap();
    connector.exit().await;

    // The second of these runs beside the first.
    let mut running = Vec::new();
    for id in [2, 3] {
        let mut later = files.connector(&world, None);
        let gateway = Gateway::new(&world, &later.wait_for("serving").await);
        let (status, refusal) = gateway.read(&body, &credential).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refusal}");
        // A new credential from the gateway reads at once.
        let (next, fresh) = read_by(&mut world, &mut service, id).await;
        let (status, record) = gateway.read(&next, &fresh).await;
        assert_eq!(status, StatusCode::OK, "{record}");
        running.push(later);
    }
}
