//! The binary's three subcommands: `ruleset` prints the rendered ruleset and
//! its digest, `check-boundary` exits by the verdict, and `serve` refuses to
//! start when a condition fails. A served stream that the Engine stops
//! allowing is cut, and the decision line says so without the Engine's words.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_net::{
    PeerCredPolicy, ServerLimits, SocketMode, UdsListener, UdsPeer, json_response, read_limited,
    serve_uds,
};
use tatarus_sidecar::{EgressRule, RulesetSpec, SidecarSpec, render_ruleset, ruleset_digest};

const BIN: &str = env!("CARGO_BIN_EXE_tatarus-sidecar");

struct Fixture {
    _dir: tempfile::TempDir,
    config: PathBuf,
    ruleset: PathBuf,
    expected_text: String,
}

/// Writes a configuration whose sidecar uid is this process's uid, a 0700
/// credential directory, and the ruleset file the init container would have
/// left, so that every check passes.
fn fixture() -> Fixture {
    fixture_on(15_001)
}

fn fixture_on(listen_port: u16) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    // The directory was just created by this process, so its owner is this
    // process's uid.
    let me = fs::metadata(dir.path()).unwrap().uid();
    let agent = me.wrapping_add(1);
    let credentials = dir.path().join("credentials");
    fs::create_dir(&credentials).unwrap();
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
    let ruleset = dir.path().join("ruleset.nft");
    let rules = vec![EgressRule::new("api.example.com".to_owned(), Some(443))];
    let expected_text = render_ruleset(&RulesetSpec {
        agent_uid: agent,
        sidecar_uid: me,
        listen_port,
        rules: &rules,
    })
    .unwrap();
    fs::write(&ruleset, &expected_text).unwrap();
    let config = dir.path().join("sidecar.json");
    fs::write(
        &config,
        serde_json::json!({
            "listen_port": listen_port,
            "engine_socket": dir.path().join("engine.sock"),
            "sidecar_identity": "spiffe://example.org/ns/agents/sa/sidecar",
            "exclusive_credentials": true,
            "agent_uid": agent,
            "sidecar_uid": me,
            "credential_dir": credentials,
            "ruleset_path": ruleset,
            "rules": [{"domain": "api.example.com", "port": 443}]
        })
        .to_string(),
    )
    .unwrap();
    Fixture {
        _dir: dir,
        config,
        ruleset,
        expected_text,
    }
}

fn run(args: &[&str], config: &Path) -> std::process::Output {
    Command::new(BIN)
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap()
}

#[test]
fn ruleset_prints_the_rendering_and_its_digest() {
    let fixture = fixture();
    let output = run(&["ruleset"], &fixture.config);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        fixture.expected_text
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(&ruleset_digest(&fixture.expected_text).to_hex()),
        "{stderr}"
    );
    // The file the binary reads is the file the library parses.
    let spec = SidecarSpec::parse(&fs::read(&fixture.config).unwrap()).unwrap();
    assert_eq!(
        render_ruleset(&spec.ruleset_spec()).unwrap(),
        fixture.expected_text
    );
}

#[test]
fn check_boundary_passes_a_correct_layout_and_fails_a_changed_ruleset() {
    let fixture = fixture();
    let output = run(&["check-boundary"], &fixture.config);
    assert!(output.status.success(), "{output:?}");

    fs::write(
        &fixture.ruleset,
        format!("{}# tampered\n", fixture.expected_text),
    )
    .unwrap();
    let output = run(&["check-boundary"], &fixture.config);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("NetworkIsolation"), "{stderr}");
}

#[test]
fn serve_refuses_to_start_when_a_condition_fails() {
    let fixture = fixture();
    fs::remove_file(&fixture.ruleset).unwrap();
    let output = run(&["serve"], &fixture.config);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("refusing to serve"), "{stderr}");
}

#[test]
fn an_invalid_configuration_is_refused_by_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bad.json");
    fs::write(&config, b"{\"engine_socket\": \"\"}").unwrap();
    for command in ["ruleset", "check-boundary", "serve"] {
        let output = run(&[command], &config);
        assert!(!output.status.success(), "{command}");
    }
    let output = run(&["ruleset"], &dir.path().join("absent.json"));
    assert!(!output.status.success());
}

#[tokio::test]
async fn serve_records_a_refusal_without_logging_request_headers() {
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let fixture = fixture_on(address.port());
    let mut child = tokio::process::Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&fixture.config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut diagnostics = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready = diagnostics.next_line().await.unwrap().unwrap();
        assert!(ready.contains("serving"), "{ready}");
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"CONNECT other.example:443 HTTP/1.1\r\nX-Test: omitted-value\r\n\r\n")
            .await
            .unwrap();
        let mut response = BufReader::new(client).lines();
        assert!(
            response
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .starts_with("HTTP/1.1 403 ")
        );
        let mut records = BufReader::new(child.stdout.take().unwrap()).lines();
        let line = records.next_line().await.unwrap().unwrap();
        assert!(!line.contains("omitted-value"));
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["request"]["host"], "other.example");
        assert_eq!(event["status"], 403);
        assert_eq!(event["outcome"], "denied_by_rules");
    })
    .await
    .expect("the service should emit the decision without a tracing subscriber");
    child.kill().await.unwrap();
}

/// A fixture whose one rule names `localhost` on `port` as an internal
/// destination, and whose `limits` member is `limits`, so that a served
/// stream can reach a listener of the test's.
fn fixture_to_localhost(
    listen_port: u16,
    port: u16,
    limits: &serde_json::Value,
) -> (Fixture, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let me = fs::metadata(dir.path()).unwrap().uid();
    let agent = me.wrapping_add(1);
    let credentials = dir.path().join("credentials");
    fs::create_dir(&credentials).unwrap();
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
    let ruleset = dir.path().join("ruleset.nft");
    let rules = vec![EgressRule::new("localhost".to_owned(), Some(port)).with_internal(true)];
    let expected_text = render_ruleset(&RulesetSpec {
        agent_uid: agent,
        sidecar_uid: me,
        listen_port,
        rules: &rules,
    })
    .unwrap();
    fs::write(&ruleset, &expected_text).unwrap();
    let socket = dir.path().join("engine.sock");
    let config = dir.path().join("sidecar.json");
    fs::write(
        &config,
        serde_json::json!({
            "listen_port": listen_port,
            "engine_socket": socket,
            "sidecar_identity": "spiffe://example.org/ns/agents/sa/sidecar",
            "exclusive_credentials": true,
            "agent_uid": agent,
            "sidecar_uid": me,
            "credential_dir": credentials,
            "ruleset_path": ruleset,
            "rules": [{"domain": "localhost", "port": port, "internal": true}],
            "limits": limits
        })
        .to_string(),
    )
    .unwrap();
    (
        Fixture {
            _dir: dir,
            config,
            ruleset,
            expected_text,
        },
        socket,
    )
}

/// An Engine on `socket` that allows the first question it is asked and
/// refuses every later one, with a reason the decision line must not carry.
fn engine_that_allows_once(socket: &Path) -> tokio::sync::oneshot::Sender<()> {
    let listener = UdsListener::bind(socket, SocketMode::OwnerOnly).unwrap();
    let policy = PeerCredPolicy::current_process().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handler = move |request: Request<Incoming>, _peer: UdsPeer| {
        let asked = Arc::clone(&asked);
        async move {
            read_limited(request.into_body(), 4096).await.unwrap();
            let reply: Response<Full<Bytes>> = if asked.fetch_add(1, Ordering::SeqCst) == 0 {
                json_response(StatusCode::OK, r#"{"v":1,"decision":"allow"}"#)
            } else {
                json_response(
                    StatusCode::OK,
                    r#"{"v":1,"decision":"deny","reason":"operator-killed-the-workload"}"#,
                )
            };
            reply
        }
    };
    tokio::spawn(serve_uds(
        listener,
        policy,
        ServerLimits::default(),
        handler,
        async {
            stopped.await.ok();
        },
    ));
    stop
}

#[tokio::test]
async fn serve_cuts_an_open_tunnel_when_the_engine_stops_allowing_it_and_logs_the_cut() {
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let destination = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = destination.local_addr().unwrap().port();
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    // The smallest interval the configuration accepts.
    let (fixture, socket) = fixture_to_localhost(
        address.port(),
        port,
        &serde_json::json!({"reauthorize_interval_ms": 1000}),
    );
    let _engine = engine_that_allows_once(&socket);
    let mut child = tokio::process::Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&fixture.config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut diagnostics = BufReader::new(child.stderr.take().unwrap()).lines();
        let ready = diagnostics.next_line().await.unwrap().unwrap();
        assert!(ready.contains("serving"), "{ready}");

        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        // The proxy counts its first interval from the question to the Engine,
        // which it asks after this request arrives. Starting the clock here
        // leaves the Engine's answer, the lookup and the connection out of the
        // margin, so a slow machine cannot make the cut look early.
        let started = std::time::Instant::now();
        client
            .write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let (mut far, _) = destination.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(client.read(&mut byte).await.unwrap(), 1);
            head.push(byte[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 200 "),
            "{:?}",
            String::from_utf8_lossy(&head)
        );
        // Quiet in both directions from here on. The cut comes from the
        // question asked again, and from nothing else: the idle limit is five
        // minutes.
        assert_eq!(client.read(&mut byte).await.unwrap_or(0), 0);
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "cut before the interval: {:?}",
            started.elapsed()
        );
        assert_eq!(far.read(&mut byte).await.unwrap_or(0), 0);

        let mut records = BufReader::new(child.stdout.take().unwrap()).lines();
        let line = records.next_line().await.unwrap().unwrap();
        assert!(!line.contains("operator-killed-the-workload"), "{line}");
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["outcome"], "reauthorization_denied", "{line}");
        assert_eq!(event["status"], 200);
        assert_eq!(event["reauthorizations"], 1);
        assert_eq!(event["request"]["host"], "localhost");
        assert_eq!(event["request"]["port"], port);
        assert!(event.get("reason").is_none(), "{line}");
        assert!(event.get("detail").is_none(), "{line}");
    })
    .await
    .expect("the service should cut the tunnel and emit the decision");
    child.kill().await.unwrap();
}

#[test]
fn a_reauthorization_interval_below_one_second_is_refused_by_every_command() {
    let fixture = fixture();
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
    document["limits"] = serde_json::json!({"reauthorize_interval_ms": 999});
    let config = fixture.config.with_file_name("short-interval.json");
    fs::write(&config, document.to_string()).unwrap();
    for command in ["ruleset", "check-boundary", "serve"] {
        let output = run(&[command], &config);
        assert!(!output.status.success(), "{command}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("limits.reauthorize_interval_ms must be at least 1000"),
            "{command}: {stderr}"
        );
    }
    // The same document with a valid value is served as usual by `ruleset`.
    document["limits"] = serde_json::json!({"reauthorize_interval_ms": 1000});
    fs::write(&config, document.to_string()).unwrap();
    assert!(run(&["ruleset"], &config).status.success());
}

#[test]
fn a_reauthorization_interval_above_a_minute_is_refused_by_every_command() {
    let fixture = fixture();
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
    document["limits"] = serde_json::json!({"reauthorize_interval_ms": 60001});
    let config = fixture.config.with_file_name("long-interval.json");
    fs::write(&config, document.to_string()).unwrap();
    for command in ["ruleset", "check-boundary", "serve"] {
        let output = run(&[command], &config);
        assert!(!output.status.success(), "{command}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("limits.reauthorize_interval_ms must be at most 60000"),
            "{command}: {stderr}"
        );
    }
    // A minute itself is accepted.
    document["limits"] = serde_json::json!({"reauthorize_interval_ms": 60000});
    fs::write(&config, document.to_string()).unwrap();
    assert!(run(&["ruleset"], &config).status.success());
}
