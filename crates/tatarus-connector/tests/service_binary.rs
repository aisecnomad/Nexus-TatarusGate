//! The service refuses, at start, the configurations that would expose the
//! backend credential or leave the connector unable to reach the backend.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use tatarus_connector::MemoryBackend;
use tatarus_core::SystemClock;

const CREDENTIAL: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

fn backend_command(credential: &Path, socket: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"));
    command
        .arg("backend")
        .arg("--socket")
        .arg(socket)
        .arg("--state-dir")
        .arg(socket.with_extension("state"))
        .arg("--credential")
        .arg(credential);
    command
}

fn stderr_of(output: std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn init_command(state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"));
    command.arg("backend-init").arg("--state-dir").arg(state);
    command
}

#[test]
fn bootstrap_is_explicit_and_verification_cannot_reset_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let seed = dir.path().join("seed.json");
    fs::write(&seed, r#"[{"id":"record-1","body":"kept","notes":[]}]"#).unwrap();

    let absent = init_command(&state).output().unwrap();
    assert!(!absent.status.success());
    assert!(
        !state.exists(),
        "verification never initializes a lost volume"
    );

    let initialized = init_command(&state)
        .arg("--seed")
        .arg(&seed)
        .output()
        .unwrap();
    assert!(initialized.status.success(), "{}", stderr_of(initialized));
    let snapshot = fs::read(state.join("records.v1")).unwrap();

    let verified = init_command(&state).output().unwrap();
    assert!(verified.status.success(), "{}", stderr_of(verified));
    assert_eq!(fs::read(state.join("records.v1")).unwrap(), snapshot);

    fs::write(&seed, "[]").unwrap();
    let reseeded = init_command(&state)
        .arg("--seed")
        .arg(&seed)
        .output()
        .unwrap();
    assert!(
        !reseeded.status.success(),
        "bootstrap cannot replace existing state"
    );
    assert_eq!(fs::read(state.join("records.v1")).unwrap(), snapshot);
}

#[test]
fn bootstrap_verification_refuses_corrupt_partial_and_active_stores() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let seed = dir.path().join("seed.json");
    fs::write(&seed, "[]").unwrap();
    assert!(
        init_command(&state)
            .arg("--seed")
            .arg(&seed)
            .status()
            .unwrap()
            .success()
    );
    let owner = fs::metadata(&state).unwrap().uid();
    let active = MemoryBackend::open_durable(&state, owner, None, Arc::new(SystemClock)).unwrap();
    assert!(!init_command(&state).output().unwrap().status.success());
    drop(active);

    fs::write(state.join("records.v1"), b"corrupt").unwrap();
    assert!(!init_command(&state).output().unwrap().status.success());
    assert!(
        !init_command(&state)
            .arg("--seed")
            .arg(&seed)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(state.join("records.v1")).unwrap(), b"corrupt");

    fs::remove_file(state.join("records.v1")).unwrap();
    assert!(!init_command(&state).output().unwrap().status.success());
    assert!(
        !init_command(&state)
            .arg("--seed")
            .arg(&seed)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !state.join("records.v1").exists(),
        "partial initialization stays fenced"
    );
}

#[test]
fn a_credential_file_others_can_read_is_refused_before_anything_is_bound() {
    let dir = tempfile::tempdir().unwrap();
    let credential = dir.path().join("credential");
    fs::write(&credential, CREDENTIAL).unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o644)).unwrap();
    let socket = dir.path().join("backend.sock");

    let output = backend_command(&credential, &socket).output().unwrap();
    assert!(!output.status.success());
    let stderr = stderr_of(output);
    assert!(stderr.contains("mode 644"), "{stderr}");
    assert!(stderr.contains("rotated"), "{stderr}");
    assert!(!stderr.contains(CREDENTIAL), "the credential is not echoed");
    assert!(!socket.exists(), "nothing was bound");

    // Group-readable is refused too.
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o640)).unwrap();
    let output = backend_command(&credential, &socket).output().unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(output).contains("mode 640"));
}

#[test]
fn a_connector_under_another_user_needs_a_shared_group() {
    let dir = tempfile::tempdir().unwrap();
    let credential = dir.path().join("credential");
    fs::write(&credential, CREDENTIAL).unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
    let socket = dir.path().join("backend.sock");

    // Some user that is not this one.
    let other_uid = u32::MAX - 2;
    let output = backend_command(&credential, &socket)
        .arg("--connector-uid")
        .arg(other_uid.to_string())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = stderr_of(output);
    assert!(stderr.contains("--socket-group"), "{stderr}");
    assert!(!socket.exists(), "nothing was bound");
}

#[test]
fn the_backend_requires_a_socket_directory_only_its_owner_can_change() {
    let dir = tempfile::tempdir().unwrap();
    let credential = dir.path().join("credential");
    fs::write(&credential, CREDENTIAL).unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
    let runtime = dir.path().join("run");
    fs::create_dir(&runtime).unwrap();
    let socket = runtime.join("backend.sock");

    let seed = dir.path().join("seed.json");
    fs::write(&seed, "[]").unwrap();
    for mode in [0o770, 0o707] {
        fs::set_permissions(&runtime, fs::Permissions::from_mode(mode)).unwrap();
        let output = backend_command(&credential, &socket)
            .arg("--seed")
            .arg(&seed)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(stderr_of(output).contains("writable only by its owner"));
        assert!(!socket.with_extension("state").exists());
        assert!(!socket.exists());
    }

    // A separate connector UID can traverse the group directory. The binary
    // should reach the existing store check (this fixture has no store).
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o710)).unwrap();
    let output = backend_command(&credential, Path::new("backend.sock"))
        .current_dir(&runtime)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(output).contains("open record store"));

    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(runtime, &alias).unwrap();
    let output = backend_command(&credential, &alias.join("backend.sock"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(output).contains("backend socket directory"));
}

#[test]
fn a_missing_or_already_initialized_store_is_never_silently_reseeded() {
    let dir = tempfile::tempdir().unwrap();
    let credential = dir.path().join("credential");
    fs::write(&credential, CREDENTIAL).unwrap();
    fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
    let socket = dir.path().join("backend.sock");
    let state = socket.with_extension("state");
    let output = backend_command(&credential, &socket).output().unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(output).contains("open record store"));
    assert!(!state.exists());
    assert!(!socket.exists());

    fs::create_dir(&state).unwrap();
    let seed = dir.path().join("seed.json");
    fs::write(&seed, "[]").unwrap();
    let output = backend_command(&credential, &socket)
        .arg("--seed")
        .arg(seed)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(output).contains("open record store"));
    assert!(!socket.exists());
}

#[test]
fn provision_once_without_a_listener_and_never_replace_spent_state() {
    let parent = tempfile::tempdir().unwrap();
    let state = parent.path().join("store");
    let seed = parent.path().join("records.json");
    let initialize = || {
        Command::new(env!("CARGO_BIN_EXE_tatarus-connector"))
            .arg("init-store")
            .arg("--state-dir")
            .arg(&state)
            .arg("--seed")
            .arg(&seed)
            .output()
            .unwrap()
    };

    fs::write(&seed, "invalid").unwrap();
    assert!(!initialize().status.success());
    assert!(!state.exists());
    fs::write(&seed, r#"[{"id":"inv-1","body":"Invoice one","notes":[]}]"#).unwrap();
    let output = initialize();
    assert!(output.status.success(), "{}", stderr_of(output));
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let snapshot = state.join("records.v1");
    let original = fs::read(&snapshot).unwrap();
    // Both commands use the same storage format. Only backend-init can
    // verify an existing store without the original seed.
    assert!(init_command(&state).output().unwrap().status.success());
    let unseeded = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"))
        .arg("init-store")
        .arg("--state-dir")
        .arg(&state)
        .output()
        .unwrap();
    assert!(!unseeded.status.success());
    assert!(stderr_of(unseeded).contains("--seed"));
    fs::write(&seed, "[]").unwrap();
    assert!(!initialize().status.success());
    assert_eq!(fs::read(&snapshot).unwrap(), original);
    // A damaged directory also requires deliberate recovery.
    fs::write(&snapshot, b"damaged").unwrap();
    assert!(!initialize().status.success());
    assert_eq!(fs::read(&snapshot).unwrap(), b"damaged");
}
