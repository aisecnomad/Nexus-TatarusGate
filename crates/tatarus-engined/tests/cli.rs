//! The binary's two subcommands: `check-config` exits by the verdict and
//! prints what it found, and `serve` refuses to start on a state document
//! that does not verify.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use tatarus_core::{TaintFlags, Txn};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_engined::{StateBody, StateDocument, TaintDoc, TreeEntry};

const BIN: &str = env!("CARGO_BIN_EXE_tatarus-engined");

struct Fixture {
    _dir: tempfile::TempDir,
    config: PathBuf,
    state: PathBuf,
    key: SigningKey,
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn body() -> StateBody {
    StateBody {
        v: 1,
        heartbeat_unix_ms: now_ms(),
        trees: vec![TreeEntry {
            agent_uid: 20_001,
            txn: Txn::from_random([1; 16]),
            taint: TaintDoc::Known(TaintFlags::CLEAN),
            killed: false,
        }],
    }
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let state = dir.path().join("state.json");
    fs::write(
        &state,
        StateDocument::sign(body(), &key)
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
    let config = dir.path().join("engined.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "socket": { "path": dir.path().join("engine.sock") },
            "sidecar_uid": 20002,
            "destinations": [
                { "suffix": "records.internal", "port": 443, "class": "internal_record" }
            ],
            "state": {
                "path": state,
                "verify_key": hex::encode(key.public_key().as_bytes()),
            },
        }))
        .unwrap(),
    )
    .unwrap();
    Fixture {
        _dir: dir,
        config,
        state,
        key,
    }
}

#[test]
fn check_config_reports_what_it_found_and_exits_zero() {
    let fixture = fixture();
    let output = Command::new(BIN)
        .args(["check-config", "--config"])
        .arg(&fixture.config)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert!(
        stdout.starts_with("ok: 1 destination rule(s), 1 tree(s)"),
        "{stdout}"
    );
    assert!(stdout.contains("freshness fresh"), "{stdout}");
}

#[test]
fn check_config_exits_non_zero_on_an_unknown_member_and_names_the_file() {
    let fixture = fixture();
    let mut json: serde_json::Value =
        serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
    json["sidecar_user"] = serde_json::json!(1);
    fs::write(&fixture.config, serde_json::to_vec(&json).unwrap()).unwrap();
    let output = Command::new(BIN)
        .args(["check-config", "--config"])
        .arg(&fixture.config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.starts_with("tatarus-engined: "), "{stderr}");
    assert!(stderr.contains("engined.json"), "{stderr}");
}

#[test]
fn check_config_exits_non_zero_when_the_state_document_does_not_verify() {
    let fixture = fixture();
    let other = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    fs::write(
        &fixture.state,
        StateDocument::sign(body(), &other)
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    let output = Command::new(BIN)
        .args(["check-config", "--config"])
        .arg(&fixture.config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("signature"), "{stderr}");
    // The right key again: the document is accepted.
    fs::write(
        &fixture.state,
        StateDocument::sign(body(), &fixture.key)
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    assert!(
        Command::new(BIN)
            .args(["check-config", "--config"])
            .arg(&fixture.config)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn serve_refuses_to_start_on_a_state_document_that_does_not_verify() {
    let fixture = fixture();
    fs::write(
        &fixture.state,
        StateDocument::unsigned(body()).to_json().unwrap(),
    )
    .unwrap();
    let output = Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&fixture.config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("not signed"), "{stderr}");
    assert!(
        !fixture.config.with_file_name("engine.sock").exists(),
        "a socket was created although the state did not verify"
    );
}

#[test]
fn the_binary_describes_its_subcommands() {
    let output = Command::new(BIN).arg("--help").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("serve"), "{stdout}");
    assert!(stdout.contains("check-config"), "{stdout}");
}
