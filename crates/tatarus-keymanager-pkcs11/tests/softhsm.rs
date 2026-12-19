//! SoftHSM exercises for the PKCS#11 KeyManager.
//!
//! These tests skip when SoftHSM or its module is absent, so a developer
//! laptop without the package still builds. CI installs SoftHSM so the
//! skip path is not the one that runs there.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

use tatarus_core::{KeyCustody, SpiffeId};
use tatarus_crypto::{AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, RootKeyClass};
use tatarus_keymanager_pkcs11::{Pkcs11Config, Pkcs11KeyManager};

static LOCK: Mutex<()> = Mutex::new(());

fn module_path() -> Option<PathBuf> {
    [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/softhsm/libsofthsm2.so",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

fn softhsm_available() -> bool {
    module_path().is_some()
        && Command::new("softhsm2-util")
            .arg("--version")
            .output()
            .is_ok()
}

fn require_softhsm_in_ci() {
    if std::env::var_os("CI").is_some() {
        assert!(
            softhsm_available(),
            "CI must install SoftHSM so the PKCS#11 tests run"
        );
        assert!(
            std::env::var_os("SOFTHSM2_CONF").is_some(),
            "CI must set SOFTHSM2_CONF"
        );
    }
}

struct Token {
    _dir: tempfile::TempDir,
    config: Pkcs11Config,
}

fn access() -> AccessPolicy {
    let id = |name: &str| {
        SpiffeId::parse(&format!("spiffe://example.org/ns/tatarus/sa/{name}")).unwrap()
    };
    AccessPolicy {
        issuer: id("issuer"),
        revocation: id("revocation"),
        freshness: id("freshness"),
        enrolment: id("enrolment"),
        ledger_checkpoint: id("ledger"),
        agent_card: id("registry"),
        argument_hash: id("gateway-hash"),
        session_seal: id("gateway-session"),
        approval_code: id("approvals"),
        subject_map: id("subject-map"),
    }
}

fn setup() -> Option<Token> {
    if !softhsm_available() {
        eprintln!("skipping PKCS#11 test: SoftHSM is not installed");
        return None;
    }
    // SoftHSM reads SOFTHSM2_CONF from the process environment. Edition 2024
    // makes `set_var` unsafe, and this crate forbids unsafe, so the runner
    // must export the variable before `cargo test`.
    let Some(conf) = std::env::var_os("SOFTHSM2_CONF") else {
        eprintln!("skipping PKCS#11 test: SOFTHSM2_CONF is not set");
        return None;
    };
    let conf = PathBuf::from(conf);
    let dir = tempfile::tempdir().unwrap();
    let listed = Command::new("softhsm2-util")
        .args(["--show-slots"])
        .output()
        .unwrap();
    let slots = String::from_utf8_lossy(&listed.stdout);
    if !slots.contains("tatarus") {
        let status = Command::new("softhsm2-util")
            .args([
                "--init-token",
                "--free",
                "--label",
                "tatarus",
                "--pin",
                "123456",
                "--so-pin",
                "123456",
            ])
            .status()
            .unwrap();
        assert!(status.success(), "softhsm2-util --init-token failed");
    }
    let pin_file = dir.path().join("pin");
    fs::write(&pin_file, b"123456\n").unwrap();
    fs::set_permissions(&pin_file, fs::Permissions::from_mode(0o600)).unwrap();
    let _ = conf;
    Some(Token {
        config: Pkcs11Config {
            module: module_path().unwrap(),
            token_label: "tatarus".to_owned(),
            pin_file,
            access: access(),
        },
        _dir: dir,
    })
}

fn with_token(test: impl FnOnce(&Token)) {
    let _guard = LOCK.lock().unwrap();
    require_softhsm_in_ci();
    if let Some(token) = setup() {
        test(&token);
    }
}

#[test]
fn softhsm_reports_evaluation_custody_and_signs() {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        let manager = Pkcs11KeyManager::open(&token.config).unwrap();
        assert_eq!(manager.custody(), KeyCustody::Evaluation);
        assert!(!manager.custody().permits_high_impact());

        let issuer = token.config.access.issuer.clone();
        let signature = manager
            .sign_with_root(RootKeyClass::Issuer, &issuer, b"mint-root")
            .unwrap();
        manager
            .root_public_key(RootKeyClass::Issuer)
            .unwrap()
            .verify_low_s(b"mint-root", &signature)
            .unwrap();
    });
}

#[test]
fn the_wrong_caller_is_denied_before_the_token_signs() {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        let manager = Pkcs11KeyManager::open(&token.config).unwrap();
        let stranger = SpiffeId::parse("spiffe://example.org/ns/tatarus/sa/stranger").unwrap();
        assert_eq!(
            manager
                .sign_with_root(RootKeyClass::Issuer, &stranger, b"mint-root")
                .unwrap_err(),
            KeyManagerError::AccessDenied
        );
        assert_eq!(
            manager
                .derive(DerivationMaster::ArgumentHash, &stranger, &[b"tenant"])
                .unwrap_err(),
            KeyManagerError::AccessDenied
        );
    });
}

#[test]
fn derivation_is_deterministic_and_binds_field_boundaries() {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        let manager = Pkcs11KeyManager::open(&token.config).unwrap();
        let caller = token.config.access.argument_hash.clone();
        let first = manager
            .derive(DerivationMaster::ArgumentHash, &caller, &[b"ab", b"c"])
            .unwrap();
        let again = manager
            .derive(DerivationMaster::ArgumentHash, &caller, &[b"ab", b"c"])
            .unwrap();
        let other = manager
            .derive(DerivationMaster::ArgumentHash, &caller, &[b"a", b"bc"])
            .unwrap();
        assert_eq!(first.expose_secret(), again.expose_secret());
        assert_ne!(first.expose_secret(), other.expose_secret());
    });
}

#[test]
fn a_missing_key_refuses_to_open() {
    with_token(|token| {
        let err = Pkcs11KeyManager::open(&token.config).unwrap_err();
        assert!(matches!(
            err,
            tatarus_keymanager_pkcs11::Pkcs11Error::KeyMissing
        ));
    });
}

#[test]
fn a_world_readable_pin_file_is_refused() {
    with_token(|token| {
        fs::set_permissions(&token.config.pin_file, fs::Permissions::from_mode(0o644)).unwrap();
        let err = Pkcs11KeyManager::open(&token.config).unwrap_err();
        assert!(matches!(
            err,
            tatarus_keymanager_pkcs11::Pkcs11Error::Pin(_)
        ));
    });
}

#[test]
fn pin_reader_rejects_a_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("pin");
    fs::write(&target, b"123456").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("pin.link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(tatarus_keymanager_pkcs11::read_pin_file(&link).is_err());
}
