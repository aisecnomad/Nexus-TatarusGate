//! The binary's three subcommands: `ruleset` prints the rendered ruleset and
//! its digest, `check-boundary` exits by the verdict, and `serve` refuses to
//! start when a condition fails.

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
