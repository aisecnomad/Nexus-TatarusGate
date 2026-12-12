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
        listen_port: 15_001,
        rules: &rules,
    })
    .unwrap();
    fs::write(&ruleset, &expected_text).unwrap();
    let config = dir.path().join("sidecar.json");
    fs::write(
        &config,
        serde_json::json!({
            "listen_port": 15001,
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
