//! Exercise real CLI stdin, exit status, Linux peer credentials and framing.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tatarus_middleware::{
    Authority, Check, Decision, Peer, Scope, Server,
    hooks::{Agent, Event, Stage},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

struct Engine {
    calls: Arc<AtomicUsize>,
    user: u32,
}

impl Authority for Engine {
    fn accepts_peer(&self, peer: Peer) -> bool {
        peer.uid() == self.user
    }
    async fn register(&self, _: &Scope) -> Option<Duration> {
        None
    }
    async fn authorize(&self, _: &Scope, _: Check<'_>) -> Decision {
        Decision::Deny
    }
    async fn hook(&self, peer: Peer, event: &Event) -> Decision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if peer.uid() != self.user
            || event.session != "registered"
            || event.call != "call_1"
            || event.cwd != "/workspace"
            || event.input != json!({"command":"test-input"})
        {
            return Decision::Deny;
        }
        match (event.agent, &event.stage, event.tool.as_str()) {
            (_, Stage::Before, "Bash") => Decision::Allow,
            (Agent::CodexCli, Stage::Before, "apply_patch") => Decision::RequireApproval,
            (Agent::ClaudeCode, Stage::Before, "Edit") => Decision::Outage,
            (_, Stage::Before, "Ask") => Decision::RequireApproval,
            (_, Stage::Before, "Outage") => Decision::Outage,
            (_, Stage::Before, "Slow") => std::future::pending().await,
            (Agent::Antigravity, Stage::Completed { failed: false }, "Bash") => Decision::Allow,
            (_, Stage::After(v), "Bash") if v == "safe" => Decision::Allow,
            _ => Decision::Deny,
        }
    }
}

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

fn socket() -> (Socket, UnixListener, u32) {
    let mut bytes = [0; 16];
    tatarus_crypto::random::fill(&mut bytes).unwrap();
    let path = Socket(std::env::temp_dir().join(tatarus_crypto::b64url_encode(&bytes)));
    let listener = UnixListener::bind(&path.0).unwrap();
    let (local, _) = UnixStream::pair().unwrap();
    (path, listener, local.peer_cred().unwrap().uid())
}

async fn invoke(
    path: &Path,
    uid: u32,
    host: &str,
    stage: &str,
    input: &str,
) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tatarus-hook"))
        .arg(host)
        .arg(stage)
        .arg(path)
        .arg(uid.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let waiter = tokio::task::spawn_blocking(move || child.wait_with_output());
    let out = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains("test-input"));
    }
    out
}

async fn run(path: &Path, uid: u32, host: &str, stage: &str, input: &str) -> i32 {
    let out = invoke(path, uid, host, stage, input).await;
    assert!(out.stdout.is_empty());
    out.status.code().unwrap()
}

fn pre(tool: &str) -> serde_json::Value {
    json!({"session_id":"registered","tool_use_id":"call_1","cwd":"/workspace",
        "hook_event_name":"PreToolUse","tool_name":tool,"tool_input":{"command":"test-input"},
        "permission_mode":"bypassPermissions","txn":"ignored"})
}

#[tokio::test]
async fn both_hosts_stop_on_denials_approval_errors_bad_input_and_unavailable_daemon() {
    let (socket, listener, uid) = socket();
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine {
        calls: calls.clone(),
        user: uid,
    };
    let daemon = tokio::spawn(
        Arc::new(Server::new(engine, Duration::from_millis(150)).unwrap()).serve(listener),
    );
    let (before, after) = ("PreToolUse", "PostToolUse");
    for (host, protected) in [("claude-code", "Edit"), ("codex-cli", "apply_patch")] {
        let allowed = pre("Bash").to_string();
        assert_eq!(run(&socket.0, uid, host, before, &allowed).await, 0);
        for tool in [protected, "Unknown", "Slow"] {
            assert_eq!(
                run(&socket.0, uid, host, before, &pre(tool).to_string()).await,
                2
            );
        }
        let mut result = pre("Bash");
        *result.get_mut("hook_event_name").unwrap() = json!(after);
        result
            .as_object_mut()
            .unwrap()
            .insert("tool_response".to_owned(), json!("safe"));
        assert_eq!(
            run(&socket.0, uid, host, after, &result.to_string()).await,
            0
        );
        *result.get_mut("tool_response").unwrap() = json!("restricted");
        assert_eq!(
            run(&socket.0, uid, host, after, &result.to_string()).await,
            2
        );
        let count = calls.load(Ordering::SeqCst);
        assert_eq!(
            run(&socket.0, uid.wrapping_add(1), host, before, &allowed).await,
            2
        );
        assert_eq!(run(&socket.0, uid, host, after, &allowed).await, 2);
        assert_eq!(run(&socket.0, uid, host, before, "{}").await, 2);
        let duplicate = allowed.replacen('{', "{\"tool_name\":\"Bash\",", 1);
        assert_eq!(run(&socket.0, uid, host, before, &duplicate).await, 2);
        assert_eq!(calls.load(Ordering::SeqCst), count);
    }
    daemon.abort();
    let _stopped = daemon.await;
    assert_eq!(
        run(
            &socket.0,
            uid,
            "codex-cli",
            before,
            &pre("Bash").to_string()
        )
        .await,
        2
    );
}

#[tokio::test]
async fn forged_allow_for_a_different_request_never_permits() {
    let (socket, listener, uid) = socket();
    let fake = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let reply = br#"{"v":1,"request_id":"other","decision":"allow","reason":"allowed","assurance":"cooperative"}"#;
        stream
            .write_u32(u32::try_from(reply.len()).unwrap())
            .await
            .unwrap();
        stream.write_all(reply).await.unwrap();
    });
    assert_eq!(
        run(
            &socket.0,
            uid,
            "claude-code",
            "PreToolUse",
            &pre("Bash").to_string()
        )
        .await,
        2
    );
    fake.await.unwrap();
}

fn assert_pre(out: &std::process::Output, host: &str, field: &str, decision: &str) {
    let blocked = decision == "deny" && host != "antigravity";
    assert_eq!(
        out.status.code(),
        Some(if blocked { 2 } else { 0 }),
        "{host}"
    );
    if host == "grok-build" && decision == "allow" {
        assert!(out.stdout.is_empty());
    } else {
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            json!({(field):decision}),
            "{host}"
        );
    }
    assert_eq!(out.stderr.is_empty(), !blocked);
}

#[test]
fn a_failed_verdict_write_never_reports_success() {
    // Antigravity normally needs exit 0 for a JSON denial. A broken
    // output stream must instead report that the hook itself failed.
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tatarus-hook"))
        .args(["antigravity", "PreToolUse", "/no-engine", "0"])
        .stdin(Stdio::null())
        .stdout(full)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!out.stderr.is_empty());
}

#[tokio::test]
async fn native_deny_responses_are_explicit_even_for_invalid_input() {
    for (host, event, field) in [
        ("antigravity", "PreToolUse", "decision"),
        ("cursor", "preToolUse", "permission"),
        ("grok-build", "PreToolUse", "decision"),
    ] {
        let out = invoke(Path::new("/no-engine"), 0, host, event, "test-input").await;
        assert_pre(&out, host, field, "deny");
    }
}

#[tokio::test]
async fn cli_routes_native_events_to_the_peer_and_blocks_without_a_fresh_allow() {
    let (socket, listener, uid) = socket();
    let calls = Arc::new(AtomicUsize::new(0));
    let daemon = tokio::spawn(
        Arc::new(
            Server::new(
                Engine {
                    calls: calls.clone(),
                    user: uid,
                },
                Duration::from_millis(500),
            )
            .unwrap(),
        )
        .serve(listener),
    );
    for (host, event, field, tool_path, mut value) in [
        (
            "cursor",
            "preToolUse",
            "permission",
            "/tool_name",
            json!({"hook_event_name":"preToolUse","conversation_id":"registered",
            "tool_use_id":"call_1","cwd":"/workspace","tool_name":"Bash","tool_input":{"command":"test-input"}}),
        ),
        (
            "antigravity",
            "PreToolUse",
            "decision",
            "/toolCall/name",
            json!({"hookEventName":"PreToolUse","conversationId":"registered",
            "cwd":"/workspace","toolCall":{"id":"call_1","name":"Bash","args":{"command":"test-input"}}}),
        ),
        (
            "grok-build",
            "PreToolUse",
            "decision",
            "/toolName",
            json!({"hookEventName":"pre_tool_use","sessionId":"registered",
            "toolUseId":"call_1","cwd":"/workspace","toolName":"Bash","toolInput":{"command":"test-input"},"toolInputTruncated":false}),
        ),
    ] {
        let before = calls.load(Ordering::SeqCst);
        // A valid event, unlike malformed stdin, must try to reach the daemon.
        let missing = socket.0.with_extension("absent");
        let out = invoke(&missing, uid, host, event, &value.to_string()).await;
        assert_pre(&out, host, field, "deny");
        for (index, (directory, peer, decision)) in [
            ("/workspace", uid, "allow"),
            ("/other", uid, "deny"),
            ("/workspace", uid.wrapping_add(1), "deny"),
        ]
        .into_iter()
        .enumerate()
        {
            value
                .as_object_mut()
                .unwrap()
                .insert("cwd".into(), json!(directory));
            let out = invoke(&socket.0, peer, host, event, &value.to_string()).await;
            assert_pre(&out, host, field, decision);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                before.saturating_add(index.saturating_add(1).min(2))
            );
        }

        for tool in ["Ask", "Outage", "Slow"] {
            let count = calls.load(Ordering::SeqCst);
            *value.pointer_mut(tool_path).unwrap() = json!(tool);
            let out = invoke(&socket.0, uid, host, event, &value.to_string()).await;
            assert_pre(&out, host, field, "deny");
            assert_eq!(calls.load(Ordering::SeqCst), count.saturating_add(1));
        }
    }
    daemon.abort();
    let _stopped = daemon.await;
}

#[tokio::test]
async fn native_post_hooks_return_an_empty_object_only_after_a_fresh_allow() {
    let (socket, listener, uid) = socket();
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine {
        calls: calls.clone(),
        user: uid,
    };
    let daemon = tokio::spawn(
        Arc::new(Server::new(engine, Duration::from_millis(500)).unwrap()).serve(listener),
    );
    for (host, stage, output_field, mut value) in [
        (
            "cursor",
            "postToolUse",
            "tool_output",
            json!({"hook_event_name":"postToolUse","conversation_id":"registered",
                "tool_use_id":"call_1","cwd":"/workspace","tool_name":"Bash",
                "tool_input":{"command":"test-input"},"tool_output":"safe"}),
        ),
        (
            "grok-build",
            "PostToolUse",
            "toolResult",
            json!({"hookEventName":"post_tool_use","sessionId":"registered",
                "toolUseId":"call_1","cwd":"/workspace","toolName":"Bash",
                "toolInput":{"command":"test-input"},"toolInputTruncated":false,
                "toolResult":"safe","toolResultTruncated":false}),
        ),
        (
            "antigravity",
            "PostToolUse",
            "error",
            json!({"hookEventName":"PostToolUse","conversationId":"registered",
                "cwd":"/workspace","toolCall":{"id":"call_1","name":"Bash",
                "args":{"command":"test-input"}}}),
        ),
    ] {
        let count = calls.load(Ordering::SeqCst);
        let out = invoke(&socket.0, uid, host, stage, &value.to_string()).await;
        assert_eq!(out.status.code(), Some(0), "{host}");
        assert_eq!(out.stdout, b"{}");
        value
            .as_object_mut()
            .unwrap()
            .insert(output_field.into(), json!("test-input"));
        assert_eq!(
            run(&socket.0, uid, host, stage, &value.to_string()).await,
            2
        );
        assert_eq!(calls.load(Ordering::SeqCst), count.saturating_add(2));
    }
    daemon.abort();
    let _stopped = daemon.await;
}
