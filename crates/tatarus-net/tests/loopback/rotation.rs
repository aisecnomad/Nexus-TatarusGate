//! Identity files: what is accepted from disk, and rotation without a
//! restart. A workload certificate lives for an hour, so replacing it while
//! connections keep arriving is the normal case.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use tatarus_core::ManualClock;
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_net::{
    HandshakeError, IdentityError, IdentityPart, IdentityPaths, IdentitySource, PeerIdentityError,
    WorkloadIdentity,
};
use tempfile::TempDir;

use crate::common::{
    HOUR, NOW, PATIENCE, Pki, client_tls, handshake, pod, server_tls, spiffe, trust_domain,
};

/// Identity files in a private directory.
struct Files {
    _dir: TempDir,
    paths: IdentityPaths,
}

impl Files {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = IdentityPaths {
            certificate_chain: dir.path().join("cert.pem"),
            private_key: dir.path().join("key.pem"),
            trust_bundle: dir.path().join("bundle.pem"),
        };
        Self { _dir: dir, paths }
    }

    /// A directory holding `issued` and a bundle.
    fn with(issued: &IssuedIdentity, bundle: &str) -> Self {
        let files = Self::new();
        files.put(issued, bundle);
        files
    }

    fn put(&self, issued: &IssuedIdentity, bundle: &str) {
        self.put_cert(issued.cert_chain_pem());
        self.put_key(issued.private_key_pem());
        self.put_bundle(bundle);
    }

    fn put_cert(&self, pem: &str) {
        crate::common::write_file(&self.paths.certificate_chain, pem.as_bytes(), 0o644);
    }

    fn put_key(&self, pem: &str) {
        crate::common::write_file(&self.paths.private_key, pem.as_bytes(), 0o600);
    }

    fn put_bundle(&self, pem: &str) {
        crate::common::write_file(&self.paths.trust_bundle, pem.as_bytes(), 0o644);
    }

    fn source(&self, pki: &Pki) -> std::sync::Arc<IdentitySource> {
        IdentitySource::from_files(self.paths.clone(), pki.clock.clone()).unwrap()
    }
}

fn load_error(files: &Files) -> IdentityError {
    WorkloadIdentity::from_files(&files.paths).unwrap_err()
}

#[test]
fn a_private_key_readable_by_group_or_others_is_refused() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());

    for ok in [0o600, 0o400] {
        fs::set_permissions(&files.paths.private_key, fs::Permissions::from_mode(ok)).unwrap();
        assert!(WorkloadIdentity::from_files(&files.paths).is_ok(), "{ok:o}");
    }
    for bad in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610, 0o601, 0o440] {
        fs::set_permissions(&files.paths.private_key, fs::Permissions::from_mode(bad)).unwrap();
        let error = load_error(&files);
        assert!(
            matches!(error, IdentityError::KeyFilePermissions { mode, .. } if mode == bad),
            "{bad:o}: {error:?}"
        );
    }
    // The same check guards a reload, so a key that becomes readable later is
    // never picked up.
    let source = {
        fs::set_permissions(&files.paths.private_key, fs::Permissions::from_mode(0o600)).unwrap();
        files.source(&pki)
    };
    fs::set_permissions(&files.paths.private_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        source.reload(),
        Err(IdentityError::KeyFilePermissions { .. })
    ));
}

#[test]
fn files_that_are_not_usable_identity_material_are_refused() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), None);

    // Missing.
    let files = Files::new();
    assert!(matches!(
        load_error(&files),
        IdentityError::Read {
            part: IdentityPart::CertificateChain,
            ..
        }
    ));

    // A directory where a file belongs.
    let files = Files::with(&issued, pki.ca.bundle_pem());
    fs::remove_file(&files.paths.trust_bundle).unwrap();
    fs::create_dir(&files.paths.trust_bundle).unwrap();
    assert!(matches!(
        load_error(&files),
        IdentityError::NotAFile {
            part: IdentityPart::TrustBundle,
            ..
        }
    ));

    // Empty or not PEM at all.
    for part in [
        IdentityPart::CertificateChain,
        IdentityPart::PrivateKey,
        IdentityPart::TrustBundle,
    ] {
        for contents in ["", "this is not PEM\n"] {
            let files = Files::with(&issued, pki.ca.bundle_pem());
            match part {
                IdentityPart::CertificateChain => files.put_cert(contents),
                IdentityPart::PrivateKey => files.put_key(contents),
                IdentityPart::TrustBundle => files.put_bundle(contents),
            }
            assert!(
                matches!(load_error(&files), IdentityError::Empty { part: p } if p == part),
                "{part} {contents:?}"
            );
        }
    }

    // PEM with a body that is not base64, and a certificate that is not one.
    let files = Files::with(&issued, pki.ca.bundle_pem());
    files.put_cert("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
    assert!(matches!(
        load_error(&files),
        IdentityError::Pem {
            part: IdentityPart::CertificateChain
        }
    ));
    let files = Files::with(&issued, pki.ca.bundle_pem());
    files.put_bundle("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    assert!(matches!(
        load_error(&files),
        IdentityError::BadTrustAnchor { index: 0 }
    ));

    // A key that is not the certificate's.
    let other = pki.issue(&spiffe("agent"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());
    files.put_key(other.private_key_pem());
    assert!(matches!(load_error(&files), IdentityError::KeyMismatch));

    // Two keys: which one is "the" key would depend on the reader.
    let files = Files::with(&issued, pki.ca.bundle_pem());
    files.put_key(&format!(
        "{}{}",
        issued.private_key_pem(),
        other.private_key_pem()
    ));
    assert!(matches!(
        load_error(&files),
        IdentityError::TooMany {
            part: IdentityPart::PrivateKey
        }
    ));

    // Too many certificates in a chain.
    let files = Files::with(&issued, pki.ca.bundle_pem());
    files.put_cert(&issued.cert_chain_pem().repeat(9));
    assert!(matches!(
        load_error(&files),
        IdentityError::TooMany {
            part: IdentityPart::CertificateChain
        }
    ));

    // A file larger than anything an issuer writes is not read to the end.
    let files = Files::with(&issued, pki.ca.bundle_pem());
    crate::common::write_file(
        &files.paths.trust_bundle,
        &vec![b'#'; 1024 * 1024 + 1],
        0o644,
    );
    assert!(matches!(
        load_error(&files),
        IdentityError::TooLarge {
            part: IdentityPart::TrustBundle
        }
    ));
}

#[test]
fn a_certificate_that_is_not_an_x509_svid_is_not_an_identity() {
    let pki = Pki::new();
    let two = pki
        .ca
        .issue_with_two_uri_names(&spiffe("a"), &spiffe("b"), HOUR, NOW)
        .unwrap();
    let files = Files::with(&two, pki.ca.bundle_pem());
    assert!(matches!(
        load_error(&files),
        IdentityError::NotAWorkloadCertificate(PeerIdentityError::MultipleUriNames { count: 2 })
    ));
    let none = pki
        .ca
        .issue_without_uri_name(&["a.dev.example"], HOUR, NOW)
        .unwrap();
    let files = Files::with(&none, pki.ca.bundle_pem());
    assert!(matches!(
        load_error(&files),
        IdentityError::NotAWorkloadCertificate(PeerIdentityError::NoUriName)
    ));
}

#[test]
fn an_identity_reports_itself_and_never_prints_its_key() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), Some(&pod(1)));
    let identity = pki.identity(&issued);
    assert_eq!(identity.spiffe_id(), &spiffe("agent"));
    assert_eq!(identity.pod_uid(), Some(&pod(1)));
    assert_eq!(identity.not_after(), issued.not_after());
    assert_eq!(
        identity.certificate_thumbprint(),
        &tatarus_crypto::sha256(issued.certificate_der())
    );
    let key_body: String = issued
        .private_key_pem()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let shown = format!("{identity:?}");
    assert!(!shown.contains(&key_body[..32]), "{shown}");
    assert!(!shown.contains("PRIVATE KEY"));
    assert!(shown.contains("[redacted]"));
    let source = IdentitySource::fixed(identity, pki.clock.clone());
    let shown = format!("{source:?}");
    assert!(!shown.contains(&key_body[..32]), "{shown}");
}

#[test]
fn a_fixed_source_has_nothing_to_reload() {
    let pki = Pki::new();
    let source = pki.workload("agent", None);
    assert!(matches!(source.reload(), Err(IdentityError::NotFileBacked)));
}

#[tokio::test]
async fn after_a_reload_the_next_handshake_presents_the_new_certificate() {
    let pki = Pki::new();
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let server = server_tls(&source, false);
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut updates = source.subscribe();
    updates.mark_unchanged();

    let before = handshake(&client, &server).await.client.unwrap();
    assert_eq!(before.pod_uid(), Some(&pod(1)));
    assert_eq!(
        before.certificate_thumbprint(),
        &tatarus_crypto::sha256(first.certificate_der())
    );

    // The issuer writes the next certificate, with a new pod instance, in
    // place of the old one.
    let second = pki.issue(&spiffe("backend"), Some(&pod(2)));
    files.put(&second, pki.ca.bundle_pem());
    // Writing the files changes nothing until the source is told.
    assert_eq!(
        handshake(&client, &server)
            .await
            .client
            .unwrap()
            .certificate_thumbprint(),
        before.certificate_thumbprint()
    );
    source.reload().unwrap();
    assert!(updates.has_changed().unwrap());

    let after = handshake(&client, &server).await;
    assert!(after.established);
    let after = after.client.unwrap();
    assert_eq!(after.pod_uid(), Some(&pod(2)));
    assert_eq!(
        after.certificate_thumbprint(),
        &tatarus_crypto::sha256(second.certificate_der())
    );
    assert_ne!(
        after.certificate_thumbprint(),
        before.certificate_thumbprint()
    );
    assert_eq!(
        source.current().certificate_thumbprint(),
        after.certificate_thumbprint()
    );
}

#[tokio::test]
async fn a_reload_that_does_not_parse_or_match_keeps_the_old_identity() {
    let pki = Pki::new();
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let server = server_tls(&source, false);
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let first_thumbprint = *source.current().certificate_thumbprint();

    let second = pki.issue(&spiffe("backend"), Some(&pod(2)));

    // The new certificate with the old key.
    files.put(&first, pki.ca.bundle_pem());
    files.put_cert(second.cert_chain_pem());
    assert!(matches!(source.reload(), Err(IdentityError::KeyMismatch)));
    // The new key with the old certificate.
    files.put(&first, pki.ca.bundle_pem());
    files.put_key(second.private_key_pem());
    assert!(matches!(source.reload(), Err(IdentityError::KeyMismatch)));
    // Garbage in each file.
    files.put(&first, pki.ca.bundle_pem());
    files.put_cert("garbage");
    assert!(source.reload().is_err());
    files.put(&first, pki.ca.bundle_pem());
    files.put_key("garbage");
    assert!(source.reload().is_err());
    files.put(&first, pki.ca.bundle_pem());
    files.put_bundle("");
    assert!(source.reload().is_err());
    // A key that others can read.
    files.put(&second, pki.ca.bundle_pem());
    fs::set_permissions(&files.paths.private_key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        source.reload(),
        Err(IdentityError::KeyFilePermissions { .. })
    ));
    // A certificate that is not an X.509-SVID, with its own matching key.
    let two = pki
        .ca
        .issue_with_two_uri_names(&spiffe("backend"), &spiffe("x"), HOUR, NOW)
        .unwrap();
    files.put(&two, pki.ca.bundle_pem());
    assert!(matches!(
        source.reload(),
        Err(IdentityError::NotAWorkloadCertificate(_))
    ));

    // Through all of it the old identity stayed in place and kept working.
    assert_eq!(source.current().certificate_thumbprint(), &first_thumbprint);
    let seen = handshake(&client, &server).await;
    assert!(seen.established);
    assert_eq!(
        seen.client.unwrap().certificate_thumbprint(),
        &first_thumbprint
    );

    // And a good replacement is still accepted afterwards.
    files.put(&second, pki.ca.bundle_pem());
    source.reload().unwrap();
    let seen = handshake(&client, &server).await.client.unwrap();
    assert_eq!(seen.pod_uid(), Some(&pod(2)));
}

#[test]
fn a_replacement_that_has_already_expired_is_not_installed() {
    // A stale certificate written by a faulty rotation would replace an
    // identity that is still good, and the node would stop serving at once
    // instead of when the good certificate ends.
    let pki = Pki::new();
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let first_thumbprint = *source.current().certificate_thumbprint();

    let stale = pki
        .ca
        .issue_expired(&spiffe("backend"), Some(&pod(2)), NOW)
        .unwrap();
    files.put(&stale, pki.ca.bundle_pem());
    assert!(matches!(source.reload(), Err(IdentityError::Expired)));
    assert_eq!(source.current().certificate_thumbprint(), &first_thumbprint);

    // The same holds at start-up: a node that cannot obtain a usable
    // identity exits instead of starting without one.
    assert!(matches!(
        IdentitySource::from_files(files.paths.clone(), pki.clock.clone()),
        Err(IdentityError::Expired)
    ));

    // The boundary: a certificate that ends exactly now is still valid.
    let ends_now = {
        let mut leaf = crate::common::template("backend");
        leaf.not_after = NOW;
        pki.ca.issue_unchecked(&leaf).unwrap()
    };
    files.put(&ends_now, pki.ca.bundle_pem());
    source.reload().unwrap();
}

#[tokio::test]
async fn the_trust_bundle_is_read_afresh_at_each_handshake() {
    let pki = Pki::new();
    let first_ca = &pki.ca;
    let second_ca = DevCa::generate(&trust_domain()).unwrap();

    let server_files = Files::with(
        &first_ca
            .issue_workload(&spiffe("backend"), None, HOUR, NOW)
            .unwrap(),
        first_ca.bundle_pem(),
    );
    let server_source = server_files.source(&pki);
    let server = server_tls(&server_source, false);

    let old_client = pki.workload("agent", None);
    let old_client = client_tls(&old_client, &spiffe("backend"));
    let new_client_cert = second_ca
        .issue_workload(&spiffe("agent"), None, HOUR, NOW)
        .unwrap();
    let new_client = crate::common::identity_trusting(&new_client_cert, second_ca.bundle_pem());
    let new_client = IdentitySource::fixed(new_client, pki.clock.clone());
    let new_client = client_tls(&new_client, &spiffe("backend"));

    assert!(handshake(&old_client, &server).await.established);
    assert!(!handshake(&new_client, &server).await.established);

    // The mesh moves to the second authority: the server's certificate and
    // its trust bundle change together, with no new configuration.
    server_files.put(
        &second_ca
            .issue_workload(&spiffe("backend"), None, HOUR, NOW)
            .unwrap(),
        second_ca.bundle_pem(),
    );
    server_source.reload().unwrap();

    let pair = handshake(&old_client, &server).await;
    assert!(
        !pair.established,
        "a client of the old authority must be refused after the move"
    );
    assert!(pair.client.is_err() || pair.server.is_err());
    assert!(handshake(&new_client, &server).await.established);
}

#[tokio::test]
async fn an_expired_certificate_is_not_presented_until_it_is_replaced() {
    let clock = std::sync::Arc::new(ManualClock::new(NOW));
    let pki = Pki {
        ca: DevCa::generate(&trust_domain()).unwrap(),
        clock: clock.clone(),
    };
    let first = pki.issue(&spiffe("backend"), None);
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let server = server_tls(&source, false);
    let client_source = pki.workload("agent", None);
    let client = client_tls(&client_source, &spiffe("backend"));

    assert!(handshake(&client, &server).await.established);

    // A lapsed rotation: the clock passes the end of the certificate.
    clock.advance(HOUR + Duration::from_secs(1));
    let later = tatarus_core::Clock::now(&*clock);
    let pair = handshake(&client, &server).await;
    assert!(
        matches!(pair.server, Err(HandshakeError::OwnIdentityExpired)),
        "{:?}",
        pair.server
    );
    assert!(!pair.established);

    // The issuer catches up; the next handshake works again. The client's own
    // certificate was issued at the old time, so it is replaced too.
    files.put(
        &pki.ca
            .issue_workload(&spiffe("backend"), None, HOUR, later)
            .unwrap(),
        pki.ca.bundle_pem(),
    );
    source.reload().unwrap();
    let fresh_client = IdentitySource::fixed(
        pki.identity(
            &pki.ca
                .issue_workload(&spiffe("agent"), None, HOUR, later)
                .unwrap(),
        ),
        pki.clock.clone(),
    );
    let client = client_tls(&fresh_client, &spiffe("backend"));
    assert!(handshake(&client, &server).await.established);
}

#[tokio::test]
async fn the_reloader_installs_a_replacement_and_ignores_a_torn_one() {
    let pki = Pki::new();
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let mut updates = source.subscribe();
    updates.mark_unchanged();
    let reloader = source.spawn_reloader(Duration::from_millis(10));

    // An issuer writes the certificate before the key. Between the two
    // writes the files disagree; that state must never be installed.
    let second = pki.issue(&spiffe("backend"), Some(&pod(2)));
    files.put_cert(second.cert_chain_pem());
    files.put_key(second.private_key_pem());

    let wanted = tatarus_crypto::sha256(second.certificate_der());
    tokio::time::timeout(PATIENCE, async {
        loop {
            updates.changed().await.unwrap();
            let installed = *updates.borrow_and_update().certificate_thumbprint();
            if installed == wanted {
                break;
            }
            // Anything installed on the way must be a whole identity.
            assert_eq!(installed, tatarus_crypto::sha256(first.certificate_der()));
        }
    })
    .await
    .expect("the reloader did not install the new identity");
    assert_eq!(source.current().pod_uid(), Some(&pod(2)));

    reloader.abort();
}

#[tokio::test]
async fn the_reloader_ends_when_its_source_is_dropped() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("backend"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let reloader = source.spawn_reloader(Duration::from_millis(10));
    drop(source);
    tokio::time::timeout(PATIENCE, reloader)
        .await
        .expect("the reloader outlived its source")
        .unwrap();
}
