#![allow(clippy::unwrap_used)]

use std::future::pending;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::json;

use super::*;

const REGISTRATION_ID: &str = "00112233445566778899aabbccddeeff";
const FIRST_CALL: &str = "00112233445566778899aabbccddeefd";
const SECOND_CALL: &str = "00112233445566778899aabbccddeeaa";
const CHECK_ID: &str = "00112233445566778899aabbccddeecc";

struct TestAuthority {
    peer: Peer,
    admitted: AtomicBool,
    calls: AtomicUsize,
    hold: AtomicBool,
}

impl Authority for TestAuthority {
    fn accepts_peer(&self, peer: Peer) -> bool {
        peer == self.peer && self.admitted.load(Ordering::SeqCst)
    }

    async fn register(&self, scope: &Scope) -> Option<Duration> {
        (scope.peer == self.peer && scope.txn == Txn::from_random([1; 16]))
            .then_some(Duration::from_secs(30))
    }

    async fn authorize(&self, scope: &Scope, check: Check<'_>) -> Decision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(scope.peer, self.peer);
        if self.hold.load(Ordering::SeqCst) {
            return pending().await;
        }
        match (check.name.as_str(), check.phase, check.payload) {
            ("notes", Phase::Before, Value::Object(_)) => Decision::Allow,
            ("notes", Phase::After, Value::Null) => Decision::Allow,
            ("sealed", Phase::Before, _) => Decision::RequireApproval,
            _ => Decision::Deny,
        }
    }
}

fn fixture() -> Server<TestAuthority> {
    let (_, check) = UnixStream::pair().unwrap();
    let cred = check.peer_cred().unwrap();
    Server::new(
        TestAuthority {
            peer: Peer {
                uid: cred.uid(),
                gid: cred.gid(),
            },
            admitted: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
            hold: AtomicBool::new(false),
        },
        Duration::from_millis(50),
    )
    .unwrap()
}

async fn request(server: &Server<TestAuthority>, body: &str) -> (Vec<u8>, Result<(), ServerError>) {
    let (mut client, stream) = UnixStream::pair().unwrap();
    let exchange = async {
        client
            .write_u32(u32::try_from(body.len()).unwrap())
            .await
            .unwrap();
        client.write_all(body.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        response
    };
    tokio::join!(exchange, server.exchange(stream))
}

async fn json_exchange(server: &Server<TestAuthority>, value: &Value) -> Value {
    let (bytes, outcome) = request(server, &value.to_string()).await;
    outcome.unwrap();
    let header = bytes.first_chunk::<4>().unwrap();
    let length = usize::try_from(u32::from_be_bytes(*header)).unwrap();
    let content = bytes.get(4..).unwrap();
    assert_eq!(content.len(), length);
    serde_json::from_slice(content).unwrap()
}

fn register(txn: Txn) -> Value {
    json!({
        "v":1, "op":"register", "request_id": REGISTRATION_ID,
        "framework":"langgraph", "txn":txn, "adapter_version":"1"
    })
}

fn check(handle: &str, call_id: &str, name: &str, phase: Phase, value: Value) -> Value {
    let mut request = json!({
        "v":1, "op":"check", "request_id":CHECK_ID, "session":handle,
        "call_id":call_id, "kind":"tool", "name":name,
        "phase":if phase == Phase::Before {"before"} else {"after"}
    });
    request.as_object_mut().unwrap().insert(
        if phase == Phase::Before {
            "input"
        } else {
            "output"
        }
        .to_owned(),
        value,
    );
    request
}

async fn registration(server: &Server<TestAuthority>) -> String {
    let response = json_exchange(server, &register(Txn::from_random([1; 16]))).await;
    assert_eq!(response.get("request_id"), Some(&json!(REGISTRATION_ID)));
    assert_eq!(response.get("outcome"), Some(&json!("registered")));
    assert_eq!(response.get("assurance"), Some(&json!("cooperative")));
    let handle = response.get("session").and_then(Value::as_str).unwrap();
    assert!(session_id(handle));
    handle.to_owned()
}

#[tokio::test]
async fn checks_a_real_peer_and_correlates_exactly_one_before_and_after() {
    let server = fixture();
    let handle = registration(&server).await;
    let before = check(
        &handle,
        FIRST_CALL,
        "notes",
        Phase::Before,
        json!({"id": 9}),
    );
    let after = check(&handle, FIRST_CALL, "notes", Phase::After, Value::Null);
    let substituted = check(&handle, FIRST_CALL, "different", Phase::After, Value::Null);
    for (request, expected) in [
        (&after, "deny"),
        (&before, "allow"),
        (&before, "deny"),
        (&substituted, "deny"),
        (&after, "allow"),
        (&after, "deny"),
    ] {
        let reply = json_exchange(&server, request).await;
        assert_eq!(reply.get("decision"), Some(&json!(expected)));
        assert_eq!(reply.get("request_id"), Some(&json!(CHECK_ID)));
    }
    assert_eq!(server.authority.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn refuses_unbound_trees_and_checks_from_a_different_account() {
    let server = fixture();
    let body = register(Txn::from_random([7; 16])).to_string();
    let (result, outcome) = request(&server, &body).await;
    assert!(result.is_empty());
    assert!(matches!(outcome, Err(ServerError::Request)));
    let handle = registration(&server).await;
    let peer = Peer {
        uid: server.authority.peer.uid().saturating_add(1),
        gid: server.authority.peer.gid(),
    };
    let decision = server
        .check(
            peer,
            &handle,
            Check {
                call_id: FIRST_CALL,
                name: &ToolName::parse("notes").unwrap(),
                kind: Kind::Tool,
                phase: Phase::Before,
                payload: &json!({}),
            },
        )
        .await;
    assert_eq!(decision, Decision::Deny);
    assert_eq!(server.authority.calls.load(Ordering::SeqCst), 0);

    server.authority.admitted.store(false, Ordering::SeqCst);
    let (mut client, daemon) = UnixStream::pair().unwrap();
    assert!(matches!(
        server.exchange(daemon).await,
        Err(ServerError::Peer)
    ));
    assert_eq!(client.read(&mut [0_u8; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn strict_frame_and_phase_errors_leave_authority_untouched() {
    let server = fixture();
    let handle = registration(&server).await;
    let good = check(&handle, FIRST_CALL, "notes", Phase::Before, json!({"id":1}));
    let wrong_phase_shape = good.to_string().replace("\"input\"", "\"output\"");
    let duplicate_argument = good.to_string().replace("\"id\":1", "\"id\":1,\"id\":2");
    let unknown_field = good
        .to_string()
        .replace("\"kind\":", "\"allow\":true,\"kind\":");
    for body in [wrong_phase_shape, duplicate_argument, unknown_field] {
        let (result, outcome) = request(&server, &body).await;
        assert!(result.is_empty());
        assert!(matches!(outcome, Err(ServerError::Request)));
    }
    let (mut client, daemon) = UnixStream::pair().unwrap();
    client
        .write_u32(u32::try_from(MAX_FRAME + 1).unwrap())
        .await
        .unwrap();
    assert!(matches!(
        server.exchange(daemon).await,
        Err(ServerError::Request)
    ));
    assert_eq!(server.authority.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn canonical_hook_results_match_the_managed_dialect() {
    let server = fixture();
    let post = |agent: &str, result: Value| {
        json!({
            "v":1, "op":"hook", "request_id":CHECK_ID,
            "event":{"agent":agent, "session":"registered", "call":"call_1",
                     "cwd":"/workspace", "tool":"Read", "input":{}, "stage":{"after":result}}
        })
    };

    // Valid events reach the default authority, which answers deny.
    for (agent, output) in [
        ("claude_code", Value::Null),
        ("codex_cli", json!({"result":"ok"})),
        ("grok_build", Value::Null),
        ("grok_build", json!(["ok"])),
        ("cursor", json!("")),
        (
            "claude_code",
            json!({"output_available":false,"failed":false}),
        ),
    ] {
        let reply = json_exchange(&server, &post(agent, output)).await;
        assert_eq!(reply.get("decision"), Some(&json!("deny")));
    }

    let completed = |agent: &str, status: Value| {
        let mut frame = post(agent, Value::Null);
        frame["event"]["stage"] = json!({"completed":status});
        frame
    };
    for failed in [true, false] {
        let frame = completed("antigravity", json!({"failed":failed}));
        let reply = json_exchange(&server, &frame).await;
        assert_eq!(reply.get("decision"), Some(&json!("deny")));
    }

    // Invalid canonical shapes are transport errors, before any decision.
    for frame in [
        completed("claude_code", json!({"failed":false})),
        completed("cursor", json!({"failed":true})),
        completed("grok_build", json!({"failed":false})),
        completed("codex_cli", json!({"failed":true})),
        completed("antigravity", json!({"failed":false,"output":"extra"})),
        completed("antigravity", json!({"failed":1})),
        completed("antigravity", json!({})),
        post(
            "antigravity",
            json!({"output_available":false,"failed":false}),
        ),
    ] {
        let (bytes, outcome) = request(&server, &frame.to_string()).await;
        assert!(matches!(outcome, Err(ServerError::Request)));
        assert!(bytes.is_empty());
    }
    for (agent, output) in [
        ("cursor", Value::Null),
        ("cursor", json!({"redacted":true})),
        ("antigravity", json!("output")),
        ("antigravity", json!({"failed":false})),
        (
            "antigravity",
            json!({"output_available":true,"failed":false}),
        ),
        ("antigravity", json!({"output_available":false,"failed":0})),
        (
            "antigravity",
            json!({"output_available":false,"failed":false,"error":"extra"}),
        ),
    ] {
        let (bytes, outcome) = request(&server, &post(agent, output).to_string()).await;
        assert!(matches!(outcome, Err(ServerError::Request)), "{agent}");
        assert!(bytes.is_empty());
    }
}

#[tokio::test]
async fn approval_outage_and_expiry_never_create_a_post_check_permission() {
    let server = fixture();
    let handle = registration(&server).await;
    let before = check(&handle, FIRST_CALL, "sealed", Phase::Before, json!({}));
    let reply = json_exchange(&server, &before).await;
    assert_eq!(reply.get("decision"), Some(&json!("require_approval")));
    let after = check(&handle, FIRST_CALL, "sealed", Phase::After, Value::Null);
    let reply = json_exchange(&server, &after).await;
    assert_eq!(reply.get("decision"), Some(&json!("deny")));

    server.authority.hold.store(true, Ordering::SeqCst);
    let second = check(&handle, SECOND_CALL, "notes", Phase::Before, json!({}));
    let (result, outcome) = request(&server, &second.to_string()).await;
    assert!(result.is_empty());
    assert!(matches!(outcome, Err(ServerError::Deadline)));
    server.authority.hold.store(false, Ordering::SeqCst);
    let reply = json_exchange(&server, &second).await;
    assert_eq!(reply.get("decision"), Some(&json!("deny")));
    server
        .registrations
        .lock()
        .await
        .get_mut(&handle)
        .unwrap()
        .expires_at = Instant::now();
    let reply = json_exchange(&server, &after).await;
    assert_eq!(reply.get("decision"), Some(&json!("deny")));
    assert_eq!(server.authority.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn binds_each_supported_wire_name_to_the_registration_and_rejects_unknowns() {
    let server = fixture();
    let txn = Txn::from_random([1; 16]);
    for name in [
        "langgraph",
        "openai_agents",
        "google_adk",
        "crewai",
        "pydantic_ai",
        "strands",
        "vercel_ai",
        "claude_code",
        "codex_cli",
        "gemini_cli",
    ] {
        let mut frame = register(Txn::from_random([1; 16]));
        frame["framework"] = json!(name);
        let (reply, outcome) = request(&server, &frame.to_string()).await;
        assert!(outcome.is_ok(), "registration failed for {name}");
        assert!(!reply.is_empty());
    }
    let mut frame = register(txn);
    frame["framework"] = json!("unregistered");
    let (reply, outcome) = request(&server, &frame.to_string()).await;
    assert!(reply.is_empty());
    assert!(outcome.is_err());
}
