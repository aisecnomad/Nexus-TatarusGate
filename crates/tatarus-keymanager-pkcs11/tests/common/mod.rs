//! Temporary, independent SoftHSM slots for the adapter's unit and integration tests.

#![allow(clippy::print_stderr)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;

use super::Pkcs11Config;
use tatarus_core::SpiffeId;
use tatarus_crypto::AccessPolicy;

static LOCK: Mutex<()> = Mutex::new(());
static NEXT_TOKEN: AtomicU32 = AtomicU32::new(0);
const PIN: &str = "123456";

pub(super) fn module_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SOFTHSM2_MODULE") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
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
    if std::env::var_os("TATARUS_REQUIRE_SOFTHSM").is_some() {
        assert!(
            softhsm_available(),
            "TATARUS_REQUIRE_SOFTHSM is set, so SoftHSM must be installed for the PKCS#11 tests"
        );
        assert!(
            std::env::var_os("SOFTHSM2_CONF").is_some(),
            "TATARUS_REQUIRE_SOFTHSM is set, so SOFTHSM2_CONF must be set"
        );
    }
}

/// A token of its own for one test, deleted when the test ends, so that no
/// test sees keys another test or an earlier run left behind.
pub(super) struct Token {
    _dir: tempfile::TempDir,
    pub(super) config: Pkcs11Config,
}

impl Drop for Token {
    fn drop(&mut self) {
        // Some loaders retain SoftHSM and its slot cache after the last
        // session closes. Only the fixture owns this module under LOCK.
        // Forget the old slot before the external utility deletes it.
        if let Ok(module) = Pkcs11::new(&self.config.module) {
            drop(module.finalize());
        }
        // Best effort: a token left behind costs disk, not correctness, since
        // every test makes a token under a label of its own.
        drop(
            Command::new("softhsm2-util")
                .arg("--module")
                .arg(&self.config.module)
                .args(["--delete-token", "--token", &self.config.token_label])
                .output(),
        );
    }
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
    if std::env::var_os("SOFTHSM2_CONF").is_none() {
        eprintln!("skipping PKCS#11 test: SOFTHSM2_CONF is not set");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let label = format!(
        "tg-{}-{}",
        std::process::id(),
        NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)
    );
    let module = module_path().unwrap();
    let status = Command::new("softhsm2-util")
        .arg("--module")
        .arg(&module)
        .args([
            "--init-token",
            "--free",
            "--label",
            &label,
            "--pin",
            PIN,
            "--so-pin",
            PIN,
        ])
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "softhsm2-util --init-token failed");
    let pin_file = dir.path().join("pin");
    fs::write(&pin_file, format!("{PIN}\n")).unwrap();
    fs::set_permissions(&pin_file, fs::Permissions::from_mode(0o600)).unwrap();
    Some(Token {
        config: Pkcs11Config {
            module,
            token_label: label,
            pin_file,
            access: access(),
        },
        _dir: dir,
    })
}

/// A logged-in session on the test's token, for setting up keys that
/// `provision` would never create. Drop it before opening the manager: the
/// login is shared by every session of the process on that token.
pub(super) fn raw_session(token: &Token) -> (Pkcs11, Session) {
    let pkcs11 = Pkcs11::new(&token.config.module).unwrap();
    match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(())
        | Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(err) => panic!("C_Initialize: {err}"),
    }
    let slot = pkcs11
        .get_slots_with_initialized_token()
        .unwrap()
        .into_iter()
        .find(|slot| {
            pkcs11.get_token_info(*slot).unwrap().label().trim() == token.config.token_label
        })
        .unwrap();
    let session = pkcs11.open_rw_session(slot).unwrap();
    session
        .login(UserType::User, Some(&AuthPin::new(PIN.into())))
        .unwrap();
    (pkcs11, session)
}

pub(super) fn with_token(test: impl FnOnce(&Token)) {
    // One failing test must not poison the lock and fail every test after
    // it: each test has its own token, so the state behind the lock is
    // still sound.
    let _guard = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    require_softhsm_in_ci();
    if let Some(token) = setup() {
        test(&token);
    }
}
