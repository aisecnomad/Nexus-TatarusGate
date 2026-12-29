//! Identity files: what is accepted from disk, and rotation without a
//! restart. A workload certificate lives for an hour, so replacing it while
//! connections keep arriving is the normal case.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use rustix::fs::{CWD, FileType, Mode, mknodat};
use tatarus_core::ManualClock;
use tatarus_devpki::{DevCa, IssuedIdentity};
use tatarus_net::{
    Client, HandshakeError, IdentityError, IdentityPart, IdentityPaths, IdentitySource,
    PeerIdentityError, WorkloadIdentity,
};
use tempfile::TempDir;

use crate::common::{
    CountingProxy, DAY, HOUR, NOW, PATIENCE, Pki, TestServer, client_tls, destination, eventually,
    get, handshake, pod, send_get, server_tls, spiffe, trust_domain,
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
fn a_pinned_source_rotates_keys_but_refuses_a_different_spiffe_identity() {
    let pki = Pki::new();
    let expected = spiffe("authority");
    let original = pki.issue(&expected, None);
    let files = Files::with(&original, pki.ca.bundle_pem());
    let source = IdentitySource::from_files_pinned(files.paths.clone(), pki.clock.clone()).unwrap();
    let initial = *source.current().certificate_thumbprint();

    let renewed = pki.issue(&expected, None);
    files.put(&renewed, pki.ca.bundle_pem());
    source.reload().unwrap();
    let latest = *source.current().certificate_thumbprint();
    assert_ne!(initial, latest);

    let different = pki.issue(&spiffe("other-authority"), None);
    files.put(&different, pki.ca.bundle_pem());
    assert!(matches!(
        source.reload(),
        Err(IdentityError::SpiffeIdChanged)
    ));
    assert_eq!(source.current().spiffe_id(), &expected);
    assert_eq!(source.current().certificate_thumbprint(), &latest);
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
fn a_chain_or_bundle_that_others_can_write_is_refused() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());

    // What peers are verified against, and what this workload is taken to be: whoever can
    // replace either can add an authority the process believes or make it present another
    // identity, so the key's rule against others reading is not the whole of it.
    for (path, part) in [
        (
            &files.paths.certificate_chain,
            IdentityPart::CertificateChain,
        ),
        (&files.paths.trust_bundle, IdentityPart::TrustBundle),
    ] {
        // Whoever may read them: they are published.
        for ok in [0o644, 0o640, 0o600, 0o444, 0o400] {
            fs::set_permissions(path, fs::Permissions::from_mode(ok)).unwrap();
            assert!(
                WorkloadIdentity::from_files(&files.paths).is_ok(),
                "{part:?} {ok:o}"
            );
        }
        for bad in [0o664, 0o646, 0o666, 0o620, 0o602, 0o660, 0o622] {
            fs::set_permissions(path, fs::Permissions::from_mode(bad)).unwrap();
            let error = load_error(&files);
            assert!(
                matches!(&error, IdentityError::FileWritableByOthers { part: found, mode, .. }
                    if *found == part && *mode == bad),
                "{part:?} {bad:o}: {error:?}"
            );
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // The same check guards a reload: a bundle that becomes writable later is not picked up, and
    // the identity in use stays.
    let source = files.source(&pki);
    let before = *source.current().certificate_thumbprint();
    fs::set_permissions(&files.paths.trust_bundle, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        source.reload(),
        Err(IdentityError::FileWritableByOthers {
            part: IdentityPart::TrustBundle,
            ..
        })
    ));
    assert_eq!(source.current().certificate_thumbprint(), &before);
}

#[test]
fn a_link_is_followed_and_the_file_it_leads_to_is_what_is_checked() {
    use std::os::unix::fs::symlink;

    // A mounted secret volume is made of links, so a link is not refused. The link itself has
    // no mode of its own to speak of: the file it leads to is the one that is read, and the one
    // whose owner and mode are checked.
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());
    let link = &files.paths.trust_bundle;
    let target = link.with_file_name("..data-bundle.pem");
    fs::rename(link, &target).unwrap();
    symlink(&target, link).unwrap();
    assert!(WorkloadIdentity::from_files(&files.paths).is_ok());

    fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        load_error(&files),
        IdentityError::FileWritableByOthers {
            part: IdentityPart::TrustBundle,
            ..
        }
    ));
}

#[test]
fn a_file_owned_by_another_account_is_refused() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("agent"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());
    let other_account = 12_345;

    for (path, part) in [
        (
            &files.paths.certificate_chain,
            IdentityPart::CertificateChain,
        ),
        (&files.paths.trust_bundle, IdentityPart::TrustBundle),
        (&files.paths.private_key, IdentityPart::PrivateKey),
    ] {
        // Giving a file away needs the privilege to: where the tests do not run as root, there
        // is no file of another account to try, and the rule is covered by its own unit test.
        if std::os::unix::fs::chown(path, Some(other_account), None).is_err() {
            eprintln!("skipped: giving a file to another account needs root");
            return;
        }
        let error = load_error(&files);
        assert!(
            matches!(&error, IdentityError::FileOwner { part: found, .. } if *found == part),
            "{part:?}: {error:?}"
        );
        // Back to the account that runs the tests, and the files are read again.
        std::os::unix::fs::chown(path, Some(rustix::process::geteuid().as_raw()), None).unwrap();
        assert!(
            WorkloadIdentity::from_files(&files.paths).is_ok(),
            "{part:?}"
        );
    }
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

    // A pipe where a file belongs is refused at once: nothing waits for a writer. The
    // load runs on a thread of its own, so a wait fails the test instead of hanging it.
    for part in [
        IdentityPart::CertificateChain,
        IdentityPart::PrivateKey,
        IdentityPart::TrustBundle,
    ] {
        let files = Files::with(&issued, pki.ca.bundle_pem());
        let source = files.source(&pki);
        let initial = source.current();
        let path = match part {
            IdentityPart::CertificateChain => &files.paths.certificate_chain,
            IdentityPart::PrivateKey => &files.paths.private_key,
            IdentityPart::TrustBundle => &files.paths.trust_bundle,
        };
        fs::remove_file(path).unwrap();
        mknodat(CWD, path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let (done, loaded) = std::sync::mpsc::channel();
        let paths = files.paths.clone();
        let reloader = source.clone();
        std::thread::spawn(move || {
            done.send([
                WorkloadIdentity::from_files(&paths).err(),
                reloader.reload().err(),
            ])
        });
        let errors = loaded
            .recv_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("a pipe at the {part} made the load wait"));
        for error in errors {
            assert!(
                matches!(&error, Some(IdentityError::NotAFile { part: p, .. }) if *p == part),
                "{part}: {error:?}"
            );
        }
        assert!(std::sync::Arc::ptr_eq(&initial, &source.current()));
    }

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

// ---- Not-yet-valid replacements -------------------------------------------

/// A leaf for `backend` that is valid from `not_before` for an hour after it.
fn starting_at(pki: &Pki, not_before: tatarus_core::UnixMillis) -> IssuedIdentity {
    let mut leaf = crate::common::template("backend");
    leaf.not_before = not_before;
    // Ends after the test's clock whatever the start.
    leaf.not_after = not_before.max(NOW).plus(HOUR.saturating_mul(2));
    pki.ca.issue_unchecked(&leaf).unwrap()
}

#[test]
fn a_replacement_that_is_not_valid_yet_is_not_installed_and_a_backdated_one_is() {
    // A replacement that every peer would refuse must not displace an
    // identity that works. A replacement whose `notBefore` is in the past,
    // which is what an issuer that backdates (SPIRE among them) writes, is
    // never in question, however far back it reaches.
    let pki = Pki::new();
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let first_thumbprint = *source.current().certificate_thumbprint();
    let skew = tatarus_net::identity::MAX_NOT_BEFORE_SKEW;

    for later in [skew + Duration::from_secs(1), HOUR, DAY] {
        files.put(&starting_at(&pki, NOW.plus(later)), pki.ca.bundle_pem());
        assert!(
            matches!(source.reload(), Err(IdentityError::NotYetValid)),
            "{later:?}"
        );
        assert_eq!(source.current().certificate_thumbprint(), &first_thumbprint);
    }

    // Backdated by a minute (the development issuer), by a day, and by a
    // year: all accepted.
    for earlier in [Duration::from_secs(60), DAY, DAY * 365] {
        let backdated = starting_at(&pki, NOW.minus(earlier));
        files.put(&backdated, pki.ca.bundle_pem());
        source.reload().unwrap();
        assert_eq!(
            source.current().certificate_thumbprint(),
            &tatarus_crypto::sha256(backdated.certificate_der()),
            "{earlier:?}"
        );
    }

    // A little ahead is a clock that disagrees, not a certificate for later:
    // up to the allowance, inclusive, it is accepted.
    for ahead in [Duration::from_secs(1), skew] {
        let nearly = starting_at(&pki, NOW.plus(ahead));
        files.put(&nearly, pki.ca.bundle_pem());
        source.reload().unwrap();
        assert_eq!(
            source.current().certificate_thumbprint(),
            &tatarus_crypto::sha256(nearly.certificate_der())
        );
    }
}

#[test]
fn a_certificate_that_is_not_valid_yet_is_accepted_at_start_up() {
    // With no identity yet there is nothing to protect, and the same files
    // become valid by themselves; refusing would only restart the node in a
    // loop. Only a replacement is held to the rule.
    let pki = Pki::new();
    let files = Files::with(&starting_at(&pki, NOW.plus(HOUR)), pki.ca.bundle_pem());
    assert!(IdentitySource::from_files(files.paths.clone(), pki.clock.clone()).is_ok());
}

#[tokio::test]
async fn the_reloader_installs_a_held_back_replacement_once_it_is_nearly_due() {
    let clock = std::sync::Arc::new(ManualClock::new(NOW));
    let pki = Pki {
        ca: DevCa::generate(&trust_domain()).unwrap(),
        clock: clock.clone(),
    };
    let first = pki.issue(&spiffe("backend"), Some(&pod(1)));
    let files = Files::with(&first, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let reloader = source.spawn_reloader(Duration::from_millis(10));

    let later = starting_at(&pki, NOW.plus(HOUR));
    files.put(&later, pki.ca.bundle_pem());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        source.current().certificate_thumbprint(),
        &tatarus_crypto::sha256(first.certificate_der()),
        "a certificate for later replaced the one in use"
    );

    clock.advance(HOUR);
    let wanted = tatarus_crypto::sha256(later.certificate_der());
    eventually("the held-back replacement is installed", || {
        source.current().certificate_thumbprint() == &wanted
    })
    .await;
    reloader.abort();
}

// ---- Rotating the trust bundle retires pooled client connections ----------

/// A client whose identity is file-backed, a server, and a relay between
/// them that counts connections.
struct Pooled {
    pki: Pki,
    files: Files,
    source: std::sync::Arc<IdentitySource>,
    client: Client,
    server: TestServer,
    relay: CountingProxy,
}

impl Pooled {
    async fn new() -> Self {
        let pki = Pki::new();
        let files = Files::with(&pki.issue(&spiffe("agent"), None), pki.ca.bundle_pem());
        let source = files.source(&pki);
        let client = Client::new(source.clone());
        let server =
            TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;
        let relay = CountingProxy::to(server.addr).await;
        Self {
            pki,
            files,
            source,
            client,
            server,
            relay,
        }
    }

    async fn get(&self) -> Result<http::StatusCode, tatarus_net::ClientError> {
        send_get(&self.client, self.relay.addr, &spiffe("backend"))
            .await
            .map(|response| response.status())
    }

    /// Replaces the client's trust bundle and reloads its identity.
    fn rotate_bundle(&self, bundle: &str) {
        self.files.put_bundle(bundle);
        self.source.reload().unwrap();
    }

    /// The client's current bundle with one more authority in it.
    fn bundle_with_another_authority(&self) -> String {
        let other = DevCa::generate(&trust_domain()).unwrap();
        format!("{}{}", self.pki.ca.bundle_pem(), other.bundle_pem())
    }
}

#[tokio::test]
async fn a_pooled_connection_is_not_used_after_its_server_is_no_longer_trusted() {
    let pooled = Pooled::new().await;
    // The pool works: the second request reuses the first connection.
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(pooled.relay.opened(), 1);
    assert_eq!(pooled.server.calls(), 2);

    // The mesh stops trusting the authority that signed the server. A new
    // connection would fail the handshake; the old one must not carry on in
    // its place.
    let other = DevCa::generate(&trust_domain()).unwrap();
    pooled.rotate_bundle(other.bundle_pem());

    let error = pooled.get().await.unwrap_err();
    assert!(error.nothing_was_sent(), "{error:?}");
    assert_eq!(pooled.server.calls(), 2, "a request went to the old server");
    eventually("the old connection is closed", || pooled.relay.live() == 0).await;
}

#[tokio::test]
async fn a_changed_bundle_that_still_trusts_the_server_costs_one_new_connection() {
    let pooled = Pooled::new().await;
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(pooled.relay.opened(), 1);

    // Reloading files that did not change is not a rotation: the pooled
    // connection stays in use.
    pooled.source.reload().unwrap();
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(pooled.relay.opened(), 1);

    // The same authorities in another order are the same bundle.
    let other = DevCa::generate(&trust_domain()).unwrap();
    let both = format!("{}{}", pooled.pki.ca.bundle_pem(), other.bundle_pem());
    let reversed = format!("{}{}", other.bundle_pem(), pooled.pki.ca.bundle_pem());
    pooled.rotate_bundle(&both);
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(
        pooled.relay.opened(),
        2,
        "an added authority retires the pool"
    );
    pooled.rotate_bundle(&reversed);
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!(
        pooled.relay.opened(),
        2,
        "the order of the bundle is not a change"
    );

    // A bundle that gained an authority retired the old connection, and the
    // old one is closed rather than left to idle.
    eventually("only the current connection is open", || {
        pooled.relay.live() == 1
    })
    .await;
}

#[tokio::test]
async fn rotating_the_bundle_closes_pooled_connections_to_destinations_not_asked_for() {
    let pooled = Pooled::new().await;
    let second_server = TestServer::describing(server_tls(
        &pooled.pki.workload("second-backend", None),
        false,
    ))
    .await;
    let second_relay = CountingProxy::to(second_server.addr).await;
    let second = destination(second_relay.addr, &spiffe("second-backend"));
    let reply = pooled
        .client
        .send(&second, get("/x"), PATIENCE)
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    // The response is read to its end, so nothing but the pool holds the
    // connection.
    crate::common::text(reply).await;
    assert_eq!(pooled.get().await.unwrap(), 200);
    assert_eq!((pooled.relay.live(), second_relay.live()), (1, 1));

    pooled.rotate_bundle(&pooled.bundle_with_another_authority());
    // Only the first destination is used again. The connection to the second
    // was verified against a bundle that no longer exists and goes with it.
    assert_eq!(pooled.get().await.unwrap(), 200);
    eventually("the unused destination's connection is closed", || {
        second_relay.live() == 0
    })
    .await;
    assert_eq!(pooled.relay.live(), 1);
    second_server.stop().await;
}

#[test]
fn an_established_transport_requires_its_exact_presentable_identity() {
    let pki = Pki::new();
    let issued = pki.issue(&spiffe("writer"), None);
    let files = Files::with(&issued, pki.ca.bundle_pem());
    let source = files.source(&pki);
    let held = source.current();
    assert!(source.is_presentable_generation(&held));
    let second = pki.identity(&issued);
    assert!(!source.is_presentable_generation(&second));
    files.put(&pki.issue(&spiffe("writer"), None), pki.ca.bundle_pem());
    source.reload().unwrap();
    assert!(!source.is_presentable_generation(&held));
    let rotated = source.current();
    assert!(source.is_presentable_generation(&rotated));
    pki.clock.advance(DAY + Duration::from_secs(1));
    assert!(!source.is_presentable_generation(&rotated));
}
