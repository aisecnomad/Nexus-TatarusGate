//! SoftHSM exercises for the PKCS#11 KeyManager.
//!
//! These tests skip when SoftHSM or its module is absent, so a developer
//! laptop without the package still builds. The Verified CI `rust` job
//! installs SoftHSM and sets `TATARUS_REQUIRE_SOFTHSM`, which turns the skip
//! into a failure there. The gate is not `CI`: other lanes, the FIPS
//! candidate among them, run the workspace tests with `CI` set and no
//! SoftHSM, and must take the skip.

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
use std::sync::atomic::{AtomicU32, Ordering};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::{AuthPin, Ulong};

use tatarus_core::{KeyCustody, SpiffeId};
use tatarus_crypto::{AccessPolicy, DerivationMaster, KeyManager, KeyManagerError, RootKeyClass};
use tatarus_keymanager_pkcs11::{Pkcs11Config, Pkcs11KeyManager};

static LOCK: Mutex<()> = Mutex::new(());
static NEXT_TOKEN: AtomicU32 = AtomicU32::new(0);
const PIN: &str = "123456";

fn module_path() -> Option<PathBuf> {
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
struct Token {
    _dir: tempfile::TempDir,
    config: Pkcs11Config,
}

impl Drop for Token {
    fn drop(&mut self) {
        // Best effort: a token left behind costs disk, not correctness, since
        // every test makes a token under a label of its own.
        drop(
            Command::new("softhsm2-util")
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
    let status = Command::new("softhsm2-util")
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
            module: module_path().unwrap(),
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
fn raw_session(token: &Token) -> (Pkcs11, Session) {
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

const SUBJECT_MAP: &str = "tatarus.master.subject_map";

/// Replaces the provisioned subject-map master, then closes the setup
/// session before checking the manager's response.
fn with_replaced_master(make: impl FnOnce(&Session, Vec<Attribute>), check: impl FnOnce(&Token)) {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        {
            let (_pkcs11, session) = raw_session(token);
            let label = Attribute::Label(SUBJECT_MAP.as_bytes().to_vec());
            for handle in session.find_objects(std::slice::from_ref(&label)).unwrap() {
                session.destroy_object(handle).unwrap();
            }
            make(
                &session,
                vec![
                    Attribute::Class(ObjectClass::SECRET_KEY),
                    Attribute::KeyType(KeyType::GENERIC_SECRET),
                    Attribute::Token(true),
                    Attribute::Sign(true),
                    label,
                ],
            );
        }
        check(token);
    });
}

fn replaced_master_is_refused(make: impl FnOnce(&Session, Vec<Attribute>)) {
    with_replaced_master(make, |token| {
        let err = Pkcs11KeyManager::open(&token.config).unwrap_err();
        assert!(
            matches!(err, tatarus_keymanager_pkcs11::Pkcs11Error::ExtractableKey),
            "{err:?}"
        );
    });
}

fn with_token(test: impl FnOnce(&Token)) {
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

#[test]
fn repeated_provisioning_preserves_all_roots_and_masters() {
    with_token(|token| {
        let config = &token.config;
        let snapshot = || {
            let manager = Pkcs11KeyManager::open(config).unwrap();
            let roots = RootKeyClass::ALL.map(|class| manager.root_public_key(class).unwrap());
            let derived = DerivationMaster::ALL.map(|master| {
                manager
                    .derive(
                        master,
                        config.access.master_user(master),
                        &[b"provision-test"],
                    )
                    .unwrap()
            });
            (roots, derived)
        };
        Pkcs11KeyManager::provision(config).unwrap();
        let (roots, derived) = snapshot();
        Pkcs11KeyManager::provision(config).unwrap();
        let (reopened_roots, reopened_derived) = snapshot();
        assert_eq!(roots, reopened_roots);
        for (before, after) in derived.iter().zip(&reopened_derived) {
            assert!(before.expose_secret() == after.expose_secret());
        }
    });
}

#[test]
fn a_master_one_byte_below_the_minimum_is_refused_on_open_and_provision() {
    with_replaced_master(
        |session, mut template| {
            template.extend([
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::ValueLen(Ulong::new(31)),
            ]);
            session
                .generate_key(&Mechanism::GenericSecretKeyGen, &template)
                .unwrap();
        },
        |token| {
            use tatarus_keymanager_pkcs11::Pkcs11Error;
            assert!(matches!(
                Pkcs11KeyManager::open(&token.config),
                Err(Pkcs11Error::Token)
            ));
            assert!(matches!(
                Pkcs11KeyManager::provision(&token.config),
                Err(Pkcs11Error::Token)
            ));
        },
    );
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

#[test]
fn a_master_imported_from_software_is_refused() {
    // Sensitive and not extractable now, but its value was in this
    // process's memory: CKA_LOCAL is false.
    replaced_master_is_refused(|session, mut template| {
        template.extend([
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Value(vec![0x5a; 32]),
        ]);
        session.create_object(&template).unwrap();
    });
}

#[test]
fn a_master_that_was_once_extractable_is_refused() {
    // Generated on the token, then switched to not extractable: it could
    // have been wrapped out before the switch, so CKA_NEVER_EXTRACTABLE is
    // false.
    replaced_master_is_refused(|session, mut template| {
        template.extend([
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(true),
            Attribute::ValueLen(Ulong::new(32)),
        ]);
        let handle = session
            .generate_key(&Mechanism::GenericSecretKeyGen, &template)
            .unwrap();
        session
            .update_attributes(handle, &[Attribute::Extractable(false)])
            .unwrap();
    });
}

#[test]
fn a_module_group_or_others_can_write_is_refused() {
    with_token(|token| {
        let copy = token.config.pin_file.with_file_name("libsofthsm2.so");
        fs::copy(module_path().unwrap(), &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o666)).unwrap();
        let mut config = token.config.clone();
        config.module = copy;
        let err = Pkcs11KeyManager::open(&config).unwrap_err();
        assert!(
            matches!(err, tatarus_keymanager_pkcs11::Pkcs11Error::Module),
            "{err:?}"
        );
    });
}

#[test]
fn a_master_usable_without_login_is_refused() {
    // Generated on the token, sensitive and never extractable, but
    // CKA_PRIVATE is false, so a session that never logged in can use it.
    replaced_master_is_refused(|session, mut template| {
        template.extend([
            Attribute::Private(false),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::ValueLen(Ulong::new(32)),
        ]);
        session
            .generate_key(&Mechanism::GenericSecretKeyGen, &template)
            .unwrap();
    });
}

#[test]
fn tampered_public_key_not_matching_private_key_is_refused_on_open() {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        {
            let (_pkcs11, session) = raw_session(token);
            let label = Attribute::Label(b"tatarus.root.issuer".to_vec());
            let old_pub = session
                .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), label.clone()])
                .unwrap();
            assert_eq!(old_pub.len(), 1);
            session.destroy_object(old_pub[0]).unwrap();
            // Plant a fresh unrelated P-256 public key under the same label.
            let p256 = vec![0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
            let (_pub_h, priv_h) = session
                .generate_key_pair(
                    &Mechanism::EccKeyPairGen,
                    &[
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::KeyType(KeyType::EC),
                        Attribute::Token(true),
                        Attribute::Verify(true),
                        label,
                        Attribute::EcParams(p256),
                    ],
                    &[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::KeyType(KeyType::EC),
                        Attribute::Token(true),
                        Attribute::Private(true),
                        Attribute::Sensitive(true),
                        Attribute::Extractable(false),
                        Attribute::Sign(true),
                        Attribute::Label(b"tatarus.attacker.key".to_vec()),
                    ],
                )
                .unwrap();
            session.destroy_object(priv_h).unwrap();
        }
        let err = Pkcs11KeyManager::open(&token.config).unwrap_err();
        assert!(
            matches!(err, tatarus_keymanager_pkcs11::Pkcs11Error::Token),
            "mismatched PUBLIC_KEY must fail self-test binding: {err:?}"
        );
    });
}

#[test]
fn half_provisioned_root_keypair_is_refused_by_provision() {
    with_token(|token| {
        Pkcs11KeyManager::provision(&token.config).unwrap();
        {
            let (_pkcs11, session) = raw_session(token);
            let label = Attribute::Label(b"tatarus.root.issuer".to_vec());
            let pub_handles = session
                .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), label])
                .unwrap();
            assert_eq!(pub_handles.len(), 1);
            session.destroy_object(pub_handles[0]).unwrap();
        }
        let err = Pkcs11KeyManager::provision(&token.config).unwrap_err();
        assert!(
            matches!(err, tatarus_keymanager_pkcs11::Pkcs11Error::KeyMissing),
            "half-provisioned keypair must fail closed: {err:?}"
        );
    });
}

#[test]
fn module_under_writable_ancestor_directory_is_refused() {
    with_token(|token| {
        let base = token.config.pin_file.parent().unwrap();
        let writable_ancestor = base.join("writable-ancestor");
        let safe_parent = writable_ancestor.join("lib");
        fs::create_dir_all(&safe_parent).unwrap();
        let copy = safe_parent.join("libsofthsm2.so");
        fs::copy(module_path().unwrap(), &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&safe_parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&writable_ancestor, fs::Permissions::from_mode(0o777)).unwrap();
        let mut config = token.config.clone();
        config.module = copy;
        let err = Pkcs11KeyManager::open(&config).unwrap_err();
        assert!(
            matches!(err, tatarus_keymanager_pkcs11::Pkcs11Error::Module),
            "writable non-sticky ancestor must be refused: {err:?}"
        );
    });
}
