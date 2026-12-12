//! The daemon end to end on a temporary socket, driven by the sidecar's own
//! `UdsAuthority`: each rule answers as a decision the sidecar parses, a peer
//! that is not the configured uid gets no answer, a malformed or oversized
//! question gets a status the sidecar treats as a protocol error, a reload
//! changes the answer, and shutdown removes the socket.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_core::{TaintFlags, Txn};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_engined::{
    AUTHORIZE_PATH, Config, Engined, FileEgressState, PROTOCOL_VERSION, StateBody, StateDocument,
    StateError, TaintDoc, TreeEntry,
};
use tatarus_net::{PeerCredPolicy, ShutdownReport, UdsClient};
use tatarus_sidecar::{
    Authority, AuthorityError, Decision, EgressRequest, RequestKind, UdsAuthority,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const CLEAN: u32 = 20_001;
const TAINTED: u32 = 20_002;
const KILLED: u32 = 20_003;
const UNKNOWN_TAINT: u32 = 20_004;
const NOBODY: u32 = 20_099;

const INTERNAL: &str = "db.records.internal";
const EXTERNAL: &str = "api.example.com";
const BLOCKED: &str = "www.example.com";
const ELSEWHERE: &str = "nowhere.example.net";

const SHORT: Duration = Duration::from_secs(5);

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn txn(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn trees() -> Vec<TreeEntry> {
    vec![
        TreeEntry {
            agent_uid: CLEAN,
            txn: txn(1),
            taint: TaintDoc::Known(TaintFlags::CLEAN),
            killed: false,
        },
        TreeEntry {
            agent_uid: TAINTED,
            txn: txn(2),
            taint: TaintDoc::Known(TaintFlags {
                untrusted_content: true,
                sensitive_data: true,
            }),
            killed: false,
        },
        TreeEntry {
            agent_uid: KILLED,
            txn: txn(3),
            taint: TaintDoc::Known(TaintFlags::CLEAN),
            killed: true,
        },
        TreeEntry {
            agent_uid: UNKNOWN_TAINT,
            txn: txn(4),
            taint: TaintDoc::Unknown,
            killed: false,
        },
    ]
}

fn body_with_heartbeat(heartbeat_unix_ms: u64) -> StateBody {
    StateBody {
        v: 1,
        heartbeat_unix_ms,
        trees: trees(),
    }
}

fn fresh_body() -> StateBody {
    body_with_heartbeat(now_ms())
}

/// The files a daemon needs, in one temporary directory.
struct Fixture {
    _dir: tempfile::TempDir,
    key: SigningKey,
    config: PathBuf,
    state: PathBuf,
    socket: PathBuf,
}

impl Fixture {
    /// A signed state document with a fresh heartbeat and a configuration
    /// that admits this process as the sidecar.
    fn new() -> Self {
        let me = PeerCredPolicy::current_process().unwrap().uid;
        Self::with_sidecar_uid(me)
    }

    fn with_sidecar_uid(sidecar_uid: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let fixture = Self {
            state: dir.path().join("state.json"),
            socket: dir.path().join("engine.sock"),
            config: dir.path().join("engined.json"),
            key,
            _dir: dir,
        };
        fixture.write_signed(fresh_body());
        fixture.write_config(sidecar_uid, &fixture.state_section_signed());
        fixture
    }

    fn state_section_signed(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.state,
            "verify_key": hex::encode(self.key.public_key().as_bytes()),
            // The timer is off in tests: reloads are explicit.
            "refresh_ms": 0,
        })
    }

    fn write_config(&self, sidecar_uid: u32, state: &serde_json::Value) {
        let config = serde_json::json!({
            "socket": { "path": self.socket },
            "sidecar_uid": sidecar_uid,
            "destinations": [
                { "suffix": "records.internal", "port": 443, "class": "internal_record" },
                { "suffix": EXTERNAL, "port": 443, "class": "external_sink" },
                { "suffix": "example.com", "port": 443, "class": "blocked" },
            ],
            "state": state,
            "limits": { "shutdown_grace_ms": 500 },
        });
        fs::write(&self.config, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    }

    fn write_document(&self, document: &StateDocument) {
        fs::write(&self.state, document.to_json().unwrap()).unwrap();
        fs::set_permissions(&self.state, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn write_signed(&self, body: StateBody) {
        self.write_document(&StateDocument::sign(body, &self.key).unwrap());
    }
}

/// A daemon serving on the fixture's socket.
struct Running {
    state: Arc<FileEgressState>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<anyhow::Result<ShutdownReport>>,
}

impl Running {
    async fn stop(mut self) -> ShutdownReport {
        self.stop.take().unwrap().send(()).ok();
        timeout(SHORT, self.task).await.unwrap().unwrap().unwrap()
    }
}

fn bind(fixture: &Fixture) -> anyhow::Result<Engined> {
    let config = Config::load(&fixture.config)?;
    Engined::bind(&config)
}

fn start(fixture: &Fixture) -> Running {
    let engined = bind(fixture).unwrap();
    let state = Arc::clone(engined.state());
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(engined.run(async {
        stopped.await.ok();
    }));
    Running {
        state,
        stop: Some(stop),
        task,
    }
}

/// The sidecar's authority client, as `tatarus-sidecar serve` builds it.
fn sidecar(socket: &Path) -> UdsAuthority {
    UdsAuthority::new(
        socket,
        PeerCredPolicy::current_process().unwrap(),
        Duration::from_secs(2),
    )
}

fn get(host: &str, agent_uid: u32) -> EgressRequest {
    EgressRequest {
        host: host.to_owned(),
        port: 443,
        kind: RequestKind::Http {
            method: "GET".to_owned(),
        },
        agent_uid,
    }
}

fn post(host: &str, agent_uid: u32) -> EgressRequest {
    EgressRequest {
        kind: RequestKind::Http {
            method: "POST".to_owned(),
        },
        ..get(host, agent_uid)
    }
}

fn connect(host: &str, agent_uid: u32) -> EgressRequest {
    EgressRequest {
        kind: RequestKind::Connect,
        ..get(host, agent_uid)
    }
}

async fn with_timeout<F: Future>(future: F) -> F::Output {
    timeout(Duration::from_secs(20), future).await.unwrap()
}

fn deny_reason(decision: Decision) -> String {
    match decision {
        Decision::Deny { reason } => reason,
        Decision::Allow => panic!("allowed"),
    }
}

/// A raw request on the socket, shaped as the sidecar shapes its own.
async fn raw(socket: &Path, method: Method, path: &str, body: &[u8]) -> StatusCode {
    let client = UdsClient::new(socket, PeerCredPolicy::current_process().unwrap());
    let mut request = Request::new(Full::new(Bytes::copy_from_slice(body)));
    *request.method_mut() = method;
    *request.uri_mut() = path.parse().unwrap();
    request
        .headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().unwrap());
    let response = client.send(request, SHORT).await.unwrap();
    response.status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_internal_record_read_on_a_clean_live_tree_is_allowed() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        assert_eq!(
            authority.authorize(&post(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        // A clean tree reaches an external sink while the node is fresh.
        assert_eq!(
            authority.authorize(&get(EXTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_external_sink_from_a_tainted_tree_is_denied_by_the_taint_floor() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let reason = deny_reason(authority.authorize(&post(EXTERNAL, TAINTED)).await.unwrap());
        assert!(reason.contains("static taint floor"), "{reason}");
        assert!(reason.len() <= tatarus_sidecar::MAX_REASON_BYTES);
        // The same tree still reads the internal record.
        assert_eq!(
            authority.authorize(&get(INTERNAL, TAINTED)).await.unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_to_an_external_sink_from_an_unknown_tree_is_denied() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let reason = deny_reason(
            authority
                .authorize(&connect(EXTERNAL, UNKNOWN_TAINT))
                .await
                .unwrap(),
        );
        assert!(reason.contains("tunnel"), "{reason}");
        let reason = deny_reason(
            authority
                .authorize(&connect(EXTERNAL, TAINTED))
                .await
                .unwrap(),
        );
        assert!(reason.contains("tunnel"), "{reason}");
        assert_eq!(
            authority
                .authorize(&connect(EXTERNAL, CLEAN))
                .await
                .unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_killed_tree_is_denied() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        for request in [
            get(INTERNAL, KILLED),
            post(EXTERNAL, KILLED),
            connect(EXTERNAL, KILLED),
        ] {
            let reason = deny_reason(authority.authorize(&request).await.unwrap());
            assert!(reason.contains("killed"), "{reason}");
        }
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_destination_is_denied() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let reason = deny_reason(authority.authorize(&get(ELSEWHERE, CLEAN)).await.unwrap());
        assert!(reason.contains("default deny"), "{reason}");
        let reason = deny_reason(authority.authorize(&get(BLOCKED, CLEAN)).await.unwrap());
        assert!(reason.contains("blocked"), "{reason}");
        // The right host on another port is unknown too.
        let other_port = EgressRequest {
            port: 8443,
            ..get(INTERNAL, CLEAN)
        };
        let reason = deny_reason(authority.authorize(&other_port).await.unwrap());
        assert!(reason.contains("default deny"), "{reason}");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_agent_uid_is_denied() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let reason = deny_reason(authority.authorize(&get(INTERNAL, NOBODY)).await.unwrap());
        assert!(reason.contains("agent uid"), "{reason}");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_heartbeat_refuses_external_sinks_and_keeps_internal_reads() {
    with_timeout(async {
        let fixture = Fixture::new();
        // Sixteen minutes old: contained. Reads on live trees still run.
        fixture.write_signed(body_with_heartbeat(now_ms() - 16 * 60 * 1_000));
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        let reason = deny_reason(authority.authorize(&get(EXTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("contained"), "{reason}");

        // Advance the heartbeat to ten seconds old: restricted.
        fixture.write_signed(body_with_heartbeat(now_ms() - 10_000));
        running.state.reload().unwrap();
        let reason = deny_reason(authority.authorize(&get(EXTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("restricted"), "{reason}");
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        let reason = deny_reason(authority.authorize(&post(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("restricted"), "{reason}");

        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_heartbeat_from_the_future_is_unverified_and_nothing_runs() {
    with_timeout(async {
        let fixture = Fixture::new();
        fixture.write_signed(body_with_heartbeat(now_ms() + 60 * 60 * 1_000));
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let reason = deny_reason(authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("unverified"), "{reason}");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_is_not_the_sidecar_uid_gets_no_answer() {
    with_timeout(async {
        let me = PeerCredPolicy::current_process().unwrap().uid;
        // The kernel reports this process's uid; the daemon expects another.
        let fixture = Fixture::with_sidecar_uid(me.wrapping_add(1));
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let error = authority
            .authorize(&get(INTERNAL, CLEAN))
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                AuthorityError::Unreachable(_) | AuthorityError::Timeout
            ),
            "{error:?}"
        );
        // Nor does a raw client: the connection is closed before it is read.
        let client = UdsClient::new(&fixture.socket, PeerCredPolicy::current_process().unwrap());
        let request = Request::builder()
            .method(Method::POST)
            .uri(AUTHORIZE_PATH)
            .body(Full::new(Bytes::from_static(b"{}")))
            .unwrap();
        assert!(client.send(request, SHORT).await.is_err());
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_question_gets_a_status_the_sidecar_treats_as_a_protocol_error() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let socket = &fixture.socket;
        // The sidecar's own shape, written by hand, is answered.
        let mut question = serde_json::to_value(get(INTERNAL, CLEAN)).unwrap();
        question["v"] = serde_json::json!(PROTOCOL_VERSION);
        let well_formed = serde_json::to_vec(&question).unwrap();
        assert_eq!(
            raw(socket, Method::POST, AUTHORIZE_PATH, &well_formed).await,
            StatusCode::OK
        );
        // Everything else is not a decision. The sidecar maps a status other
        // than 200 to `AuthorityError::Protocol`, an outage.
        assert_eq!(
            raw(socket, Method::POST, AUTHORIZE_PATH, b"{not json").await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            raw(socket, Method::POST, AUTHORIZE_PATH, b"").await,
            StatusCode::BAD_REQUEST
        );
        let mut other_version = question.clone();
        other_version["v"] = serde_json::json!(2);
        assert_eq!(
            raw(
                socket,
                Method::POST,
                AUTHORIZE_PATH,
                &serde_json::to_vec(&other_version).unwrap()
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        let mut extra = question.clone();
        extra["extra"] = serde_json::json!(true);
        assert_eq!(
            raw(
                socket,
                Method::POST,
                AUTHORIZE_PATH,
                &serde_json::to_vec(&extra).unwrap()
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        let mut no_method = question.clone();
        no_method.as_object_mut().unwrap().remove("method");
        assert_eq!(
            raw(
                socket,
                Method::POST,
                AUTHORIZE_PATH,
                &serde_json::to_vec(&no_method).unwrap()
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            raw(socket, Method::GET, AUTHORIZE_PATH, &well_formed).await,
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            raw(socket, Method::POST, "/v1/egress/other", &well_formed).await,
            StatusCode::NOT_FOUND
        );
        // The daemon still answers afterwards.
        assert_eq!(
            sidecar(socket)
                .authorize(&get(INTERNAL, CLEAN))
                .await
                .unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_question_is_bounded() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let mut padded = serde_json::to_vec(&serde_json::json!({
            "v": PROTOCOL_VERSION,
            "host": INTERNAL,
            "port": 443,
            "kind": "connect",
            "agent_uid": CLEAN,
        }))
        .unwrap();
        // Still valid JSON, five times the limit.
        padded.pop();
        padded.extend_from_slice(b",\"pad\":\"");
        padded.extend(std::iter::repeat_n(
            b'x',
            5 * tatarus_engined::MAX_REQUEST_BYTES,
        ));
        padded.extend_from_slice(b"\"}");
        assert_eq!(
            raw(&fixture.socket, Method::POST, AUTHORIZE_PATH, &padded).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            sidecar(&fixture.socket)
                .authorize(&get(INTERNAL, CLEAN))
                .await
                .unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_closes_the_socket() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        assert!(fixture.socket.exists());
        let authority = sidecar(&fixture.socket);
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        let report = running.stop().await;
        assert_eq!(report.connections_cut_off, 0);
        assert!(!fixture.socket.exists(), "the socket file was left behind");
        let error = authority
            .authorize(&get(INTERNAL, CLEAN))
            .await
            .unwrap_err();
        assert!(matches!(error, AuthorityError::Unreachable(_)), "{error:?}");
        // The path is free for a successor.
        let again = start(&fixture);
        assert_eq!(
            sidecar(&fixture.socket)
                .authorize(&get(INTERNAL, CLEAN))
                .await
                .unwrap(),
            Decision::Allow
        );
        again.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_answer_is_parsed_by_the_sidecar_without_a_protocol_error() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        let mut allowed = 0;
        let mut denied = 0;
        for uid in [CLEAN, TAINTED, KILLED, UNKNOWN_TAINT, NOBODY] {
            for host in [INTERNAL, EXTERNAL, BLOCKED, ELSEWHERE] {
                for request in [get(host, uid), post(host, uid), connect(host, uid)] {
                    match authority.authorize(&request).await {
                        Ok(Decision::Allow) => allowed += 1,
                        Ok(Decision::Deny { reason }) => {
                            assert!(!reason.is_empty(), "{request:?}");
                            assert!(reason.len() <= tatarus_sidecar::MAX_REASON_BYTES);
                            denied += 1;
                        }
                        Err(error) => panic!("{request:?}: {error:?}"),
                    }
                }
            }
        }
        // Fresh node: the clean tree reaches both listed classes (6), and the
        // tainted and unknown trees reach the internal record (6).
        assert_eq!(allowed, 12);
        assert_eq!(denied, 5 * 4 * 3 - 12);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_picks_up_a_new_document_and_keeps_the_old_one_on_failure() {
    with_timeout(async {
        let fixture = Fixture::new();
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );

        // The clean tree is killed in a new document.
        let mut body = fresh_body();
        body.trees[0].killed = true;
        fixture.write_signed(body);
        running.state.reload().unwrap();
        let reason = deny_reason(authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("killed"), "{reason}");

        // A document under another key is refused and the kill stays.
        let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        fixture.write_document(&StateDocument::sign(fresh_body(), &other).unwrap());
        assert!(running.state.reload().is_err());
        let reason = deny_reason(authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("killed"), "{reason}");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_heartbeat_cannot_undo_a_kill() {
    with_timeout(async {
        let fixture = Fixture::new();
        let first = now_ms();
        fixture.write_signed(body_with_heartbeat(first));
        let running = start(&fixture);
        let authority = sidecar(&fixture.socket);
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );

        // A later document kills the clean tree. Its heartbeat is a little
        // ahead of the first, inside the tolerance for a clock.
        let mut kill = body_with_heartbeat(first + 100);
        kill.trees[0].killed = true;
        fixture.write_signed(kill);
        running.state.reload().unwrap();
        let reason = deny_reason(authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("killed"), "{reason}");

        // The first document, still properly signed, is put back in the file.
        // The node does not go back to it: the tree stays killed.
        fixture.write_signed(body_with_heartbeat(first));
        assert!(matches!(
            running.state.reload(),
            Err(StateError::OlderHeartbeat)
        ));
        let reason = deny_reason(authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap());
        assert!(reason.contains("killed"), "{reason}");

        // A document that is later than the kill is the writer's word and is
        // taken, so the rule does not freeze the node on the kill document.
        fixture.write_signed(body_with_heartbeat(first + 200));
        running.state.reload().unwrap();
        assert_eq!(
            authority.authorize(&get(INTERNAL, CLEAN)).await.unwrap(),
            Decision::Allow
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_document_that_does_not_verify_is_a_refusal_to_start() {
    with_timeout(async {
        let fixture = Fixture::new();
        let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        fixture.write_document(&StateDocument::sign(fresh_body(), &other).unwrap());
        let error = bind(&fixture).unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
        assert!(
            !fixture.socket.exists(),
            "a socket was created before the state verified"
        );

        fixture.write_document(&StateDocument::unsigned(fresh_body()));
        let error = bind(&fixture).unwrap_err();
        assert!(format!("{error:#}").contains("not signed"), "{error:#}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsigned_document_is_accepted_only_when_configured_and_private() {
    with_timeout(async {
        let fixture = Fixture::new();
        let me = PeerCredPolicy::current_process().unwrap().uid;
        fixture.write_config(
            me,
            &serde_json::json!({ "path": fixture.state, "unsigned": true, "refresh_ms": 0 }),
        );
        fixture.write_document(&StateDocument::unsigned(fresh_body()));
        let mut incomplete = Config::load(&fixture.config).unwrap();
        incomplete.state.unsigned = false;
        assert!(incomplete.check().is_err());
        assert!(Engined::bind(&incomplete).is_err());
        assert!(!fixture.socket.exists());
        assert!(incomplete.verifier().is_err());
        let running = start(&fixture);
        assert_eq!(
            sidecar(&fixture.socket)
                .authorize(&get(INTERNAL, CLEAN))
                .await
                .unwrap(),
            Decision::Allow
        );
        running.stop().await;

        fs::set_permissions(&fixture.state, fs::Permissions::from_mode(0o666)).unwrap();
        let error = bind(&fixture).unwrap_err();
        assert!(format!("{error:#}").contains("writable"), "{error:#}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_config_reports_the_table_and_the_state_without_a_socket() {
    with_timeout(async {
        let fixture = Fixture::new();
        let checked = Config::load(&fixture.config).unwrap().check().unwrap();
        assert_eq!(checked.destinations, 3);
        assert_eq!(checked.state.trees, 4);
        assert_eq!(
            checked.state.freshness,
            tatarus_revocation::Freshness::Fresh
        );
        assert!(!fixture.socket.exists());

        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
        json["unknown"] = serde_json::json!(1);
        fs::write(&fixture.config, serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(Config::load(&fixture.config).is_err());
    })
    .await;
}

#[test]
fn the_wire_constants_match_the_sidecar() {
    assert_eq!(AUTHORIZE_PATH, tatarus_sidecar::AUTHORIZE_PATH);
    assert_eq!(PROTOCOL_VERSION, tatarus_sidecar::PROTOCOL_VERSION);
    assert_eq!(
        tatarus_engined::MAX_REQUEST_BYTES,
        tatarus_sidecar::MAX_RESPONSE_BYTES
    );
    assert_eq!(
        tatarus_engine::egress::MAX_REASON_BYTES,
        tatarus_sidecar::MAX_REASON_BYTES
    );
}
