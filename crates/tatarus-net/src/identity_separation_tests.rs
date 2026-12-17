//! Separate valid certificates deliberately reuse keys in these regression
//! fixtures. Comparing certificate DER digests cannot enforce key separation.

use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Barrier;

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use tatarus_core::ManualClock;

const FIRST: &str = "spiffe://paired.test/ns/gateway/sa/listener";
const SECOND: &str = "spiffe://paired.test/ns/gateway/sa/sender";

struct Authority {
    params: CertificateParams,
    key: KeyPair,
    bundle: String,
}

impl Authority {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let bundle = params.self_signed(&key).unwrap().pem();
        Self {
            params,
            key,
            bundle,
        }
    }

    fn write(&self, root: &Path, role: &str, id: &str, key: &KeyPair) -> IdentityPaths {
        let dir = root.join(role);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut params = CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        params.is_ca = IsCa::ExplicitNoCa;
        params.subject_alt_names = vec![SanType::URI(id.try_into().unwrap())];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = params
            .signed_by(key, &Issuer::from_params(&self.params, &self.key))
            .unwrap();
        let paths = IdentityPaths {
            certificate_chain: dir.join("chain.pem"),
            private_key: dir.join("key.pem"),
            trust_bundle: dir.join("bundle.pem"),
        };
        fs::write(&paths.certificate_chain, cert.pem()).unwrap();
        fs::write(&paths.private_key, key.serialize_pem()).unwrap();
        fs::write(&paths.trust_bundle, &self.bundle).unwrap();
        for path in [
            &paths.certificate_chain,
            &paths.private_key,
            &paths.trust_bundle,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        paths
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(UnixMillis(1_800_000_000_000)))
}

#[test]
fn separate_certificates_with_one_key_are_refused_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Authority::new();
    let key = KeyPair::generate().unwrap();
    let first = ca.write(dir.path(), "first", FIRST, &key);
    let second = ca.write(dir.path(), "second", SECOND, &key);
    let a = WorkloadIdentity::from_files(&first).unwrap();
    let b = WorkloadIdentity::from_files(&second).unwrap();
    assert_ne!(a.spiffe_id(), b.spiffe_id());
    assert_ne!(a.certificate_thumbprint(), b.certificate_thumbprint());
    assert_eq!(
        a.public_key_digest().unwrap(),
        b.public_key_digest().unwrap()
    );
    assert!(matches!(
        IdentitySource::from_files_separated(first, second, clock()),
        Err(IdentityError::IdentitySeparation)
    ));
}

#[test]
fn paired_roles_require_distinct_workloads_in_the_same_domain() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Authority::new();
    let first = ca.write(dir.path(), "first", FIRST, &KeyPair::generate().unwrap());
    for second_id in [FIRST, "spiffe://foreign.test/ns/gateway/sa/sender"] {
        let second = ca.write(
            dir.path(),
            "second",
            second_id,
            &KeyPair::generate().unwrap(),
        );
        assert!(matches!(
            IdentitySource::from_files_separated(first.clone(), second, clock()),
            Err(IdentityError::IdentitySeparation)
        ));
    }
}

#[test]
fn both_roles_refuse_rotation_onto_the_other_installed_key() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Authority::new();
    let first_key = KeyPair::generate().unwrap();
    let second_key = KeyPair::generate().unwrap();
    let first_paths = ca.write(dir.path(), "first", FIRST, &first_key);
    let second_paths = ca.write(dir.path(), "second", SECOND, &second_key);
    let (first, second) =
        IdentitySource::from_files_separated(first_paths, second_paths, clock()).unwrap();
    let first_old = first.current();
    let second_old = second.current();

    ca.write(dir.path(), "first", FIRST, &second_key);
    assert!(matches!(
        first.reload(),
        Err(IdentityError::IdentitySeparation)
    ));
    assert!(Arc::ptr_eq(&first.current(), &first_old));
    ca.write(dir.path(), "second", SECOND, &first_key);
    assert!(matches!(
        second.reload_if_changed(),
        Err(IdentityError::IdentitySeparation)
    ));
    assert!(Arc::ptr_eq(&second.current(), &second_old));

    let fresh_key = KeyPair::generate().unwrap();
    ca.write(dir.path(), "first", FIRST, &fresh_key);
    assert!(first.reload_if_changed().unwrap());
    assert!(!first.reload_if_changed().unwrap());
    ca.write(dir.path(), "second", SECOND, &fresh_key);
    assert!(matches!(
        second.reload(),
        Err(IdentityError::IdentitySeparation)
    ));
    assert!(Arc::ptr_eq(&second.current(), &second_old));

    ca.write(dir.path(), "second", FIRST, &KeyPair::generate().unwrap());
    assert!(matches!(
        second.reload(),
        Err(IdentityError::SpiffeIdChanged)
    ));
    ca.write(dir.path(), "second", SECOND, &KeyPair::generate().unwrap());
    second.reload().unwrap();
    assert_ne!(
        first.current().public_key_digest().unwrap(),
        second.current().public_key_digest().unwrap()
    );
}

#[test]
fn concurrent_rotations_cannot_install_one_key_in_both_roles() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Authority::new();
    let first_paths = ca.write(dir.path(), "first", FIRST, &KeyPair::generate().unwrap());
    let second_paths = ca.write(dir.path(), "second", SECOND, &KeyPair::generate().unwrap());
    let (first, second) =
        IdentitySource::from_files_separated(first_paths, second_paths, clock()).unwrap();
    for _ in 0..16 {
        let shared_new_key = KeyPair::generate().unwrap();
        ca.write(dir.path(), "first", FIRST, &shared_new_key);
        ca.write(dir.path(), "second", SECOND, &shared_new_key);
        let barrier = Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                first.reload()
            });
            let b = scope.spawn(|| {
                barrier.wait();
                second.reload()
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        assert!(matches!(
            if a.is_err() { a } else { b },
            Err(IdentityError::IdentitySeparation)
        ));
        assert_ne!(
            first.current().public_key_digest().unwrap(),
            second.current().public_key_digest().unwrap()
        );
    }
}

#[test]
fn poisoned_pair_guard_preserves_both_installed_generations() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Authority::new();
    let first_paths = ca.write(dir.path(), "first", FIRST, &KeyPair::generate().unwrap());
    let second_paths = ca.write(dir.path(), "second", SECOND, &KeyPair::generate().unwrap());
    let (first, second) =
        IdentitySource::from_files_separated(first_paths, second_paths, clock()).unwrap();
    let first_old = first.current();
    let second_old = second.current();
    let guard = first.separation.as_ref().unwrap().keys.clone();
    assert!(
        std::thread::spawn(move || {
            let _lock = guard.lock().unwrap();
            panic!("test interrupted paired identity publication");
        })
        .join()
        .is_err()
    );
    for (source, previous) in [(&first, first_old), (&second, second_old)] {
        assert!(matches!(
            source.reload(),
            Err(IdentityError::IdentitySeparation)
        ));
        assert!(Arc::ptr_eq(&source.current(), &previous));
    }
}
