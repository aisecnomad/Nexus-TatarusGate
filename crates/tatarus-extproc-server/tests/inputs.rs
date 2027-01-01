//! What the processing server reads before it serves, and what it refuses.
//!
//! The signed state is written to files as an operator would hold it: the
//! trust roots, the Registry envelope, the Token Service's working
//! certificates and a platform policy bundle signed by two people. The node
//! audit key is a seed file and its chain comes from the deployment's
//! enrolment root. The revocation feed follows a real distribution service
//! on loopback over mutual TLS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::deployment::{World, domain};
use common::{NOW, Pki, engine};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{KeyCustody, PodUid, SpiffeId, TrustDomain};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_devpki::DevCa;
use tatarus_extproc_server::feed::{FeedEvent, follow};
use tatarus_extproc_server::files::{
    FileError, InputPaths, Inputs, LoadError, POLICY_VERSION_FILE, REGISTRY_VERSION_FILE,
    check_node_identity, load_node_signer, read_file, read_private, read_public_key, read_seed,
};
use tatarus_net::{
    Address, Client, IdentitySource, ServerTlsPolicy, WorkloadIdentity, server_config,
};
use tatarus_pap::BundleLoadError;
use tatarus_pap::bundle::engine_floor_record_path;
use tatarus_policy::BundleVersion;
use tatarus_registry::RegistryError;
use tatarus_revocation::Freshness;
use tatarus_revocation_api::{DistributionClient, serve_distribution};
use tatarus_revocation_state::revocation::{
    Authority, Block, Kill, Kind, Operation, Replica, Selector, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;
use tatarus_wal::SignerError;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};

const PATIENCE: Duration = Duration::from_secs(15);

// ---- The signed state on disk -----------------------------------------------------

/// The files of one deployment, and the directory that holds them.
struct Disk {
    _dir: TempDir,
    paths: InputPaths,
}

impl Disk {
    /// Writes the World's roots and working certificates, `registry` and
    /// `bundle`.
    fn new(world: &World, registry: &[u8], bundle: &Envelope) -> Self {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        let disk = Self {
            paths: InputPaths {
                trust_roots: dir.path().join("trust-roots.json"),
                trust_roots_sha256: sha256(&world.roots_bytes),
                registry: dir.path().join("registry.json"),
                working_certificates: dir.path().join("working-certificates.json"),
                policy_bundle: dir.path().join("policy-bundle.json"),
                state_directory: state,
            },
            _dir: dir,
        };
        fs::write(&disk.paths.trust_roots, &world.roots_bytes).unwrap();
        fs::write(
            &disk.paths.working_certificates,
            serde_json::to_vec(world.token_service.published_working_certificates()).unwrap(),
        )
        .unwrap();
        disk.write_registry(registry);
        disk.write_bundle(bundle);
        disk
    }

    fn write_registry(&self, bytes: &[u8]) {
        fs::write(&self.paths.registry, bytes).unwrap();
    }

    fn write_bundle(&self, bundle: &Envelope) {
        fs::write(
            &self.paths.policy_bundle,
            canonical_bytes_of(bundle).unwrap(),
        )
        .unwrap();
    }

    fn open(&self) -> Result<(Inputs, tatarus_extproc_server::files::Loaded), LoadError> {
        Inputs::open(self.paths.clone(), domain(), NOW)
    }

    fn state_files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.paths.state_directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

#[test]
fn two_valid_signatures_cannot_substitute_a_different_release_floor() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let other = tatarus_policy::RELEASE_1A_FLOOR.replace("gateway-mode-only", "different-rule");
    let bundle = world.bundle_with_floor(&world.schema_of(&file), 1, &other);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    assert!(matches!(disk.open(), Err(LoadError::ReleaseFloorMismatch)));
    assert!(!disk.state_files().contains(&POLICY_VERSION_FILE.to_owned()));
}

#[test]
fn the_signed_state_loads_from_files_and_the_guards_record_it() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);

    let (inputs, loaded) = disk.open().unwrap();

    assert_eq!(loaded.trust.registry.version(), 1);
    assert_eq!(inputs.policy_version(), Some(BundleVersion(1)));
    assert!(!loaded.trust.working_certificates.is_empty());
    let floor_record = engine_floor_record_path(Path::new(POLICY_VERSION_FILE))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    for name in [
        REGISTRY_VERSION_FILE,
        POLICY_VERSION_FILE,
        floor_record.as_str(),
    ] {
        assert!(
            disk.state_files().iter().any(|held| held == name),
            "{name} is not in {:?}",
            disk.state_files()
        );
    }
}

#[test]
fn trust_roots_other_than_the_pinned_document_are_refused_before_any_guard_is_opened() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let mut disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    disk.paths.trust_roots_sha256 = sha256(b"another document");

    let error = disk.open().unwrap_err();

    assert!(matches!(error, LoadError::TrustRoots(_)), "{error}");
    assert!(disk.state_files().is_empty(), "{:?}", disk.state_files());
}

#[test]
fn roots_for_another_trust_domain_are_refused() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);

    let error = Inputs::open(
        disk.paths.clone(),
        TrustDomain::parse("other.example").unwrap(),
        NOW,
    )
    .unwrap_err();

    assert!(matches!(error, LoadError::TrustDomain { .. }), "{error}");
}

#[test]
fn a_bundle_proved_against_another_schema_is_refused_before_the_policy_guard_accepts_it() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let wider = world.registry_file_with_more_tools(1);
    let (schema, wider_schema) = (world.schema_of(&file), world.schema_of(&wider));
    assert_ne!(
        schema.text(),
        wider_schema.text(),
        "the variant must change the schema"
    );
    let disk = Disk::new(
        &world,
        &world.signed_registry(&file),
        &world.policy_bundle(&wider_schema, 1),
    );

    let error = disk.open().unwrap_err();

    assert!(
        matches!(
            error,
            LoadError::SchemaMismatch {
                registry_version: 1,
                bundle_version: 1
            }
        ),
        "{error}"
    );
    // Had the policy guard accepted version 1 of the refused bundle, the
    // right bundle of the same version would now be refused as a second
    // document under one version.
    disk.write_bundle(&world.policy_bundle(&schema, 1));
    let (inputs, _) = disk.open().unwrap();
    assert_eq!(inputs.policy_version(), Some(BundleVersion(1)));
}

#[test]
fn an_older_registry_is_refused_after_a_newer_one() {
    let world = World::new();
    let newer = world.registry_file_at(2);
    let bundle = world.policy_bundle(&world.schema_of(&newer), 1);
    let disk = Disk::new(&world, &world.signed_registry(&newer), &bundle);
    drop(disk.open().unwrap());

    disk.write_registry(&world.signed_registry(&world.registry_file_at(1)));
    let error = disk.open().unwrap_err();

    assert!(
        matches!(error, LoadError::Registry(RegistryError::Version(_))),
        "{error}"
    );
}

#[test]
fn an_older_policy_bundle_is_refused_after_a_newer_one() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let schema = world.schema_of(&file);
    let disk = Disk::new(
        &world,
        &world.signed_registry(&file),
        &world.policy_bundle(&schema, 2),
    );
    drop(disk.open().unwrap());

    disk.write_bundle(&world.policy_bundle(&schema, 1));
    let error = disk.open().unwrap_err();

    assert!(
        matches!(error, LoadError::Bundle(BundleLoadError::Rollback(_))),
        "{error}"
    );
}

#[test]
fn an_empty_working_certificate_set_is_refused() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    fs::write(&disk.paths.working_certificates, b"[]").unwrap();

    let error = disk.open().unwrap_err();

    assert!(matches!(error, LoadError::NoWorkingCertificates), "{error}");
}

#[test]
fn reload_refuses_a_registry_whose_tools_need_another_schema_and_takes_one_that_does_not() {
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    let (inputs, _) = disk.open().unwrap();

    disk.write_registry(&world.signed_registry(&world.registry_file_with_more_tools(2)));
    let error = inputs.reload_trust(NOW).unwrap_err();
    assert!(
        matches!(
            error,
            LoadError::SchemaMismatch {
                registry_version: 2,
                bundle_version: 1
            }
        ),
        "{error}"
    );

    disk.write_registry(&world.signed_registry(&world.registry_file_at(3)));
    let trust = inputs.reload_trust(NOW).unwrap();
    assert_eq!(trust.registry.version(), 3);
}

#[test]
fn failed_reload_never_advances_the_registry_version_guard() {
    let world = World::new();
    let v1 = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&v1), 1);
    let disk = Disk::new(&world, &world.signed_registry(&v1), &bundle);
    let (inputs, _) = disk.open().unwrap();

    // Registry v2 arrives while the working-certificate set is empty (`N1` PoC).
    let good_certs = fs::read(&disk.paths.working_certificates).unwrap();
    disk.write_registry(&world.signed_registry(&world.registry_file_at(2)));
    fs::write(&disk.paths.working_certificates, b"[]").unwrap();
    let error = inputs.reload_trust(NOW).unwrap_err();
    assert!(matches!(error, LoadError::NoWorkingCertificates), "{error}");

    // Restoring v1 and valid certificates must still reload cleanly: the guard
    // stayed at version 1 rather than latching version 2 on the failed reload.
    disk.write_registry(&world.signed_registry(&v1));
    fs::write(&disk.paths.working_certificates, &good_certs).unwrap();
    let reloaded_v1 = inputs.reload_trust(NOW).unwrap();
    assert_eq!(reloaded_v1.registry.version(), 1);

    // Likewise, `reload_trust_staged` validates v2 without advancing the guard
    // until `commit_registry` is called.
    disk.write_registry(&world.signed_registry(&world.registry_file_at(2)));
    let staged_v2 = inputs.reload_trust_staged(NOW).unwrap();
    assert_eq!(staged_v2.registry.version(), 2);

    // Without committing v2 (e.g., if `deployment.check_trust` refused it),
    // v1 remains accepted and is not rejected as a rollback.
    disk.write_registry(&world.signed_registry(&v1));
    assert_eq!(inputs.reload_trust(NOW).unwrap().registry.version(), 1);

    // Once committed, v2 is persisted and v1 is refused as a rollback.
    inputs.commit_registry(&staged_v2.registry).unwrap();
    let rollback = inputs.reload_trust(NOW).unwrap_err();
    assert!(
        matches!(
            rollback,
            LoadError::Registry(tatarus_registry::RegistryError::Version(_))
        ),
        "{rollback}"
    );
}

#[tokio::test]
async fn refused_registry_commit_never_publishes_a_staged_trust_state() {
    use tatarus_extproc_server::deployment::{DeploymentError, WorkingKeyPolicy};

    let world = World::new();
    let v1 = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&v1), 1);
    let disk = Disk::new(&world, &world.signed_registry(&v1), &bundle);
    let (inputs, _) = disk.open().unwrap();
    let deployment = world.deployment(Some(600));

    // A slower reload was staged before another reload committed v3.
    disk.write_registry(&world.signed_registry(&world.registry_file_at(2)));
    let supplied = inputs.reload_trust_staged(NOW).unwrap();
    let retained = inputs.reload_trust_policy_staged(NOW).unwrap();
    disk.write_registry(&world.signed_registry(&world.registry_file_at(3)));
    let latest = inputs.reload_trust_staged(NOW).unwrap();
    deployment
        .replace_trust_persisted(latest, WorkingKeyPolicy::Supplied, &inputs)
        .unwrap();
    let active = deployment.trust();
    assert_eq!(active.registry.version(), 3);
    for (stale, policy) in [
        (supplied, WorkingKeyPolicy::Supplied),
        (retained, WorkingKeyPolicy::RetainVerified),
    ] {
        assert!(matches!(
            deployment.replace_trust_persisted(stale, policy, &inputs),
            Err(DeploymentError::RegistryCommit(_))
        ));
        assert!(Arc::ptr_eq(&active, &deployment.trust()));
    }
}

#[tokio::test]
async fn staged_trust_and_policy_reload_upgrades_schema_and_policy_live_and_refuses_rollback() {
    use tatarus_extproc_server::deployment::{DeploymentError, WorkingKeyPolicy};

    let world = World::new();
    let v1 = world.registry_file_at(1);
    let b1 = world.policy_bundle(&world.schema_of(&v1), 1);
    let disk = Disk::new(&world, &world.signed_registry(&v1), &b1);
    let (inputs, loaded) = disk.open().unwrap();
    assert_eq!(inputs.policy_version(), Some(BundleVersion(1)));

    let deployment = world.deployment(Some(600));
    // Seed engine with v1 policy store from disk.
    deployment.replace_policy_store(loaded.policy).unwrap();
    assert_eq!(
        deployment.with_engine(|e| e.policy_store().floor_version().0),
        1
    );

    // 1. Advancing Registry schema WITHOUT a matching policy bundle still fails closed (SchemaMismatch).
    let v2_more = world.registry_file_with_more_tools(2);
    disk.write_registry(&world.signed_registry(&v2_more));
    let mismatch = inputs
        .reload_trust_and_policy_staged(NOW, true)
        .unwrap_err();
    assert!(
        matches!(
            mismatch,
            LoadError::SchemaMismatch {
                registry_version: 2,
                bundle_version: 1
            }
        ),
        "{mismatch}"
    );

    // 2. Writing a matching signed policy bundle v2 for the expanded Registry schema allows
    //    atomic live reload of BOTH Registry and PolicyStore without restarting!
    let b2 = world.policy_bundle(&world.schema_of(&v2_more), 2);
    disk.write_bundle(&b2);
    let staged = inputs.reload_trust_and_policy_staged(NOW, true).unwrap();
    assert!(staged.policy.is_some());
    let (_keys, swap) = deployment
        .replace_trust_and_policy_persisted(staged, WorkingKeyPolicy::Supplied, &inputs, NOW)
        .unwrap();
    let swap = swap.expect("policy store should have swapped");
    assert_eq!(swap.previous_floor, BundleVersion(1));
    assert_eq!(swap.next_floor, BundleVersion(2));
    assert_eq!(deployment.trust().registry.version(), 2);
    assert_eq!(inputs.policy_version(), Some(BundleVersion(2)));
    assert_eq!(
        deployment.with_engine(|e| e.policy_store().floor_version().0),
        2
    );

    // 3. Re-running reload with unchanged v2 files is a clean no-op for the policy store.
    let noop = inputs.reload_trust_and_policy_staged(NOW, true).unwrap();
    assert!(noop.policy.is_none());

    // 4. Rolling policy bundle back to v1 (even with matching schema) is refused before any swap.
    let b1_for_v2 = world.policy_bundle(&world.schema_of(&v2_more), 1);
    disk.write_bundle(&b1_for_v2);
    let staged_rollback = inputs.reload_trust_and_policy_staged(NOW, true).unwrap();
    let err = deployment
        .replace_trust_and_policy_persisted(
            staged_rollback,
            WorkingKeyPolicy::Supplied,
            &inputs,
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err, DeploymentError::PolicyReload(_)),
        "expected PolicyReload refusal, got {err:?}"
    );
    assert_eq!(inputs.policy_version(), Some(BundleVersion(2)));
    assert_eq!(
        deployment.with_engine(|e| e.policy_store().floor_version().0),
        2
    );
}

// ---- Key files ------------------------------------------------------------------------

fn write_mode(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn a_seed_that_others_can_read_is_refused_and_one_only_its_owner_can_read_is_taken() {
    let dir = TempDir::new().unwrap();
    for mode in [0o640, 0o604, 0o660, 0o644] {
        let path = write_mode(dir.path(), &format!("seed-{mode:o}"), &[7; 32], mode);
        let error = read_seed(&path).unwrap_err();
        assert!(
            matches!(error, FileError::Exposed { .. }),
            "{mode:o}: {error}"
        );
    }
    let path = write_mode(dir.path(), "seed", &[7; 32], 0o600);
    assert_eq!(*read_seed(&path).unwrap(), [7; 32]);
}

#[test]
fn a_seed_with_a_second_name_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = write_mode(dir.path(), "seed", &[7; 32], 0o600);
    fs::hard_link(&path, dir.path().join("copy")).unwrap();

    let error = read_seed(&path).unwrap_err();

    assert!(
        matches!(error, FileError::Links { links: 2, .. }),
        "{error}"
    );
}

#[test]
fn key_files_of_any_other_length_or_kind_are_refused() {
    let dir = TempDir::new().unwrap();
    for length in [0_usize, 31, 33, 64] {
        let path = write_mode(
            dir.path(),
            &format!("key-{length}"),
            &vec![7; length],
            0o600,
        );
        let error = read_seed(&path).unwrap_err();
        assert!(
            matches!(error, FileError::KeyLength { .. }),
            "{length}: {error}"
        );
        let error = read_public_key(&path).unwrap_err();
        assert!(
            matches!(error, LoadError::File(FileError::KeyLength { .. })),
            "{length}: {error}"
        );
    }
    let error = read_public_key(dir.path()).unwrap_err();
    assert!(
        matches!(error, LoadError::File(FileError::NotRegular { .. })),
        "{error}"
    );
    let key = signing_key_from_seed(&[9; 32]).unwrap().public_key();
    let path = write_mode(dir.path(), "public", key.as_bytes(), 0o644);
    assert_eq!(read_public_key(&path).unwrap(), key);
}

#[test]
fn projected_signed_documents_load_and_reload_after_a_generation_switch() {
    use std::os::unix::fs::symlink;

    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    let root = disk.paths.registry.parent().unwrap();
    let first = root.join("..first");
    let next = root.join("..next");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&next).unwrap();
    for path in [
        &disk.paths.trust_roots,
        &disk.paths.registry,
        &disk.paths.working_certificates,
        &disk.paths.policy_bundle,
    ] {
        let name = path.file_name().unwrap();
        fs::copy(path, next.join(name)).unwrap();
        fs::rename(path, first.join(name)).unwrap();
        symlink(Path::new("..data").join(name), path).unwrap();
    }
    symlink("..first", root.join("..data")).unwrap();
    let (inputs, loaded) = disk.open().unwrap();
    assert_eq!(loaded.trust.registry.version(), 1);
    fs::write(
        next.join("registry.json"),
        world.signed_registry(&world.registry_file_at(2)),
    )
    .unwrap();
    symlink("..next", root.join("..data_tmp")).unwrap();
    fs::rename(root.join("..data_tmp"), root.join("..data")).unwrap();
    assert_eq!(inputs.reload_trust(NOW).unwrap().registry.version(), 2);
}

#[test]
fn only_bounded_documents_can_use_in_volume_projected_links() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let root = dir.path().join("projected");
    let generation = root.join("..first");
    fs::create_dir_all(&generation).unwrap();
    let target = write_mode(&generation, "input", &[7; 32], 0o600);
    let link = root.join("input");
    symlink("..data/input", &link).unwrap();
    symlink("..first", root.join("..data")).unwrap();
    assert_eq!(read_file(&link, 32).unwrap(), [7; 32]);
    assert!(matches!(
        read_file(&link, 31),
        Err(FileError::TooLarge { .. })
    ));
    assert!(matches!(read_seed(&link), Err(FileError::Io { .. })));
    assert!(matches!(read_private(&link, 32), Err(FileError::Io { .. })));

    let outside = write_mode(dir.path(), "input", b"external", 0o600);
    fs::remove_file(target).unwrap();
    symlink(outside, generation.join("input")).unwrap();
    assert!(matches!(read_file(&link, 32), Err(FileError::Io { .. })));
    fs::remove_file(root.join("..data")).unwrap();
    symlink("..", root.join("..data")).unwrap();
    assert!(matches!(read_file(&link, 32), Err(FileError::Io { .. })));
}

#[test]
fn a_symlink_is_not_followed_when_a_secret_or_config_file_is_opened() {
    let dir = TempDir::new().unwrap();
    let target = write_mode(dir.path(), "target", &[7; 32], 0o600);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let seed = read_seed(&link).unwrap_err();
    let config = read_private(&link, 64).unwrap_err();
    assert!(
        matches!(seed, FileError::Io { .. }),
        "a symlink must not be opened as the seed: {seed}"
    );
    assert!(
        matches!(config, FileError::Io { .. }),
        "a symlink must not be opened as configuration: {config}"
    );
}

#[test]
fn a_config_file_group_can_read_is_refused_with_that_reason() {
    let dir = TempDir::new().unwrap();
    let path = write_mode(dir.path(), "adapters.json", b"{}", 0o640);
    let error = read_private(&path, 1024).unwrap_err();
    let text = error.to_string();
    assert!(matches!(error, FileError::Exposed { .. }), "{error}");
    assert!(
        text.contains("readable"),
        "group read is not only a write bit: {text}"
    );
    let path = write_mode(dir.path(), "private.json", b"{}", 0o600);
    assert_eq!(read_private(&path, 1024).unwrap(), b"{}");
}

#[test]
fn a_named_pipe_at_an_input_path_is_refused_without_waiting_for_a_writer() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("pipe");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &path,
        rustix::fs::Mode::from_raw_mode(0o600),
    )
    .unwrap();
    // Opening a pipe for reading waits for a writer, so a reader that opened
    // it as a file would hang the server's start instead of refusing it.
    let (sender, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let refused = matches!(read_file(&path, 1024), Err(FileError::NotRegular { .. }))
            && matches!(read_seed(&path), Err(FileError::NotRegular { .. }))
            && matches!(
                read_public_key(&path),
                Err(LoadError::File(FileError::NotRegular { .. }))
            );
        let _sent = sender.send(refused);
    });

    let refused = outcome
        .recv_timeout(PATIENCE)
        .expect("a read of the pipe waited for a writer");
    assert!(refused);
}

#[test]
fn a_file_key_is_taken_under_evaluation_custody_and_refused_under_hardware_custody() {
    let dir = TempDir::new().unwrap();
    let seed = [5_u8; 32];
    let seed_path = write_mode(dir.path(), "node.key", &seed, 0o600);
    let public = signing_key_from_seed(&seed).unwrap().public_key();
    let write_chain = |pki: &Pki, key| {
        let path = dir.path().join("node-chain.json");
        fs::write(
            &path,
            serde_json::to_vec(&pki.chain_for(&engine(), key)).unwrap(),
        )
        .unwrap();
        path
    };

    let evaluation = Pki::new(KeyCustody::Evaluation);
    let chain = write_chain(&evaluation, public.clone());
    let signer = load_node_signer(&seed_path, &chain, &evaluation.roots, NOW).unwrap();
    assert_eq!(signer.subject(), &engine());
    assert_eq!(signer.custody(), KeyCustody::Evaluation);

    let hardware = Pki::new(KeyCustody::Hardware);
    let chain = write_chain(&hardware, public);
    let error = load_node_signer(&seed_path, &chain, &hardware.roots, NOW).unwrap_err();
    assert!(
        matches!(error, LoadError::Signer(SignerError::CustodyClaim)),
        "{error}"
    );

    let other = SigningKey::generate(SignatureAlgorithm::Ed25519)
        .unwrap()
        .public_key();
    let chain = write_chain(&evaluation, other);
    let error = load_node_signer(&seed_path, &chain, &evaluation.roots, NOW).unwrap_err();
    assert!(matches!(error, LoadError::Signer(_)), "{error}");
}

#[test]
fn a_node_key_certified_for_another_workload_or_pod_than_this_one_is_refused() {
    let dir = TempDir::new().unwrap();
    let seed = [6_u8; 32];
    let seed_path = write_mode(dir.path(), "node.key", &seed, 0o600);
    let public = signing_key_from_seed(&seed).unwrap().public_key();
    let pki = Pki::new(KeyCustody::Evaluation);
    let ca = DevCa::generate(&domain()).unwrap();
    let pod = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c33").unwrap();
    let other_pod = PodUid::parse("0b6e3c52-7a41-4d8e-a1f0-2c9d5e7b8a16").unwrap();
    let signer_for = |chain_pod: Option<&PodUid>| {
        let path = dir.path().join("node-chain.json");
        let chain = pki.chain_for_pod(&engine(), chain_pod, public.clone());
        fs::write(&path, serde_json::to_vec(&chain).unwrap()).unwrap();
        load_node_signer(&seed_path, &path, &pki.roots, NOW).unwrap()
    };

    // A chain that names no pod: the workload it names, in any pod.
    let unpinned = signer_for(None);
    check_node_identity(&unpinned, &workload(&ca, &engine(), None)).unwrap();
    check_node_identity(&unpinned, &workload(&ca, &engine(), Some(&pod))).unwrap();
    let error =
        check_node_identity(&unpinned, &workload(&ca, &test_id("engine"), None)).unwrap_err();
    assert!(
        matches!(error, LoadError::NodeOfAnotherWorkload { .. }),
        "{error}"
    );

    // A chain that names a pod: that pod, and no other or none.
    let pinned = signer_for(Some(&pod));
    check_node_identity(&pinned, &workload(&ca, &engine(), Some(&pod))).unwrap();
    for presented in [None, Some(&other_pod)] {
        let error = check_node_identity(&pinned, &workload(&ca, &engine(), presented)).unwrap_err();
        assert!(
            matches!(error, LoadError::NodeOfAnotherPod { .. }),
            "{presented:?}: {error}"
        );
    }
}

// ---- The revocation feed ----------------------------------------------------------

const CLUSTER: &str = "local";
const ENTRY_SEED: [u8; 32] = [31; 32];
const FRESHNESS_SEED: [u8; 32] = [32; 32];

fn test_id(account: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://dev.example/ns/test/sa/{account}")).unwrap()
}

fn workload(ca: &DevCa, id: &SpiffeId, pod: Option<&PodUid>) -> WorkloadIdentity {
    let leaf = ca
        .issue_workload(id, pod, Duration::from_secs(3600), NOW)
        .unwrap();
    WorkloadIdentity::from_pem(
        leaf.cert_chain_pem().as_bytes(),
        leaf.private_key_pem().as_bytes(),
        ca.bundle_pem().as_bytes(),
    )
    .unwrap()
}

fn identity(ca: &DevCa, id: &SpiffeId) -> Arc<IdentitySource> {
    let clock = Arc::new(tatarus_core::ManualClock::new(NOW));
    IdentitySource::fixed(workload(ca, id, None), clock)
}

fn replica() -> Arc<Mutex<Replica>> {
    Arc::new(Mutex::new(
        Replica::new(
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap().public_key(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap().public_key(),
        )
        .unwrap(),
    ))
}

/// A revocation authority serving its feed on loopback to `readers`.
struct Served {
    _dir: TempDir,
    authority: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    address: Address,
    ca: DevCa,
    _stop: oneshot::Sender<()>,
}

async fn authority(readers: &[SpiffeId]) -> Served {
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join("kills");
    Authority::initialize(&journal).unwrap();
    let authority = Arc::new(Mutex::new(
        Authority::open(
            &journal,
            CLUSTER,
            signing_key_from_seed(&ENTRY_SEED).unwrap(),
            signing_key_from_seed(&FRESHNESS_SEED).unwrap(),
        )
        .unwrap(),
    ));
    let ca = DevCa::generate(&TrustDomain::parse("dev.example").unwrap()).unwrap();
    let tls = server_config(
        identity(&ca, &test_id("revocation")),
        ServerTlsPolicy {
            allowed_trust_domains: [TrustDomain::parse("dev.example").unwrap()].into(),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::from(listener.local_addr().unwrap());
    let (updates, published) = watch::channel(());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(serve_distribution(
        listener,
        tls,
        authority.clone(),
        readers.iter().cloned().collect(),
        published,
        async move {
            let _stopped = stopped.await;
        },
    ));
    Served {
        _dir: dir,
        authority,
        updates,
        address,
        ca,
        _stop: stop,
    }
}

/// Follows `address` as the gateway into `replica`, and hands back the
/// events.
fn start_feed(
    ca: &DevCa,
    address: Address,
    replica: &Arc<Mutex<Replica>>,
) -> mpsc::UnboundedReceiver<FeedEvent> {
    let client = DistributionClient::new(
        Client::new(identity(ca, &test_id("gateway"))),
        address,
        test_id("revocation"),
    );
    let (events, received) = mpsc::unbounded_channel();
    let replica = replica.clone();
    tokio::spawn(async move {
        follow(&client, &replica, |event| {
            let _closed = events.send(event);
        })
        .await;
    });
    received
}

async fn next(events: &mut mpsc::UnboundedReceiver<FeedEvent>) -> FeedEvent {
    tokio::time::timeout(PATIENCE, events.recv())
        .await
        .expect("no feed event in time")
        .expect("the feed ended")
}

fn selector() -> Selector {
    Selector {
        tenant: "drill".into(),
        kind: Kind::Transaction,
        value: "del-00000000-0000-4000-8000-000000000001".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_feed_makes_the_replica_fresh_and_applies_a_kill_as_it_is_committed() {
    let served = authority(&[test_id("gateway")]).await;
    let replica = replica();
    let mut events = start_feed(&served.ca, served.address.clone(), &replica);

    assert_eq!(
        next(&mut events).await,
        FeedEvent::Subscribed { sequence: 0 }
    );
    assert_eq!(next(&mut events).await, FeedEvent::Fresh { sequence: 0 });
    assert_eq!(
        replica.lock().unwrap().freshness(Instant::now()),
        Freshness::Fresh
    );
    assert!(
        replica
            .lock()
            .unwrap()
            .check(&[selector()], Operation::HighImpact, Instant::now())
            .is_ok()
    );

    served
        .authority
        .lock()
        .unwrap()
        .kill(Kill::operator(selector(), "test-operator", "drill"))
        .unwrap();
    served.updates.send_replace(());

    assert_eq!(next(&mut events).await, FeedEvent::Fresh { sequence: 1 });
    assert_eq!(
        replica
            .lock()
            .unwrap()
            .check(&[selector()], Operation::HighImpact, Instant::now()),
        Err(Block::Revoked)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authority_that_refuses_the_gateway_voids_the_proof_it_held() {
    let served = authority(&[test_id("someone-else")]).await;
    let replica = replica();
    {
        // The replica holds a proof from before the authority turned the
        // gateway away.
        let heartbeat = served
            .authority
            .lock()
            .unwrap()
            .heartbeat(unix_ms().unwrap())
            .unwrap();
        replica
            .lock()
            .unwrap()
            .apply_heartbeat(&heartbeat, unix_ms().unwrap(), Instant::now())
            .unwrap();
    }
    assert_eq!(
        replica.lock().unwrap().freshness(Instant::now()),
        Freshness::Fresh
    );
    let mut events = start_feed(&served.ca, served.address.clone(), &replica);

    let event = next(&mut events).await;
    let FeedEvent::Lost { proof_held, reason } = &event else {
        panic!("expected the feed to be lost, got {event:?}");
    };
    assert!(!proof_held, "{reason}");
    assert_eq!(
        replica.lock().unwrap().freshness(Instant::now()),
        Freshness::Unverified
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_authority_lets_the_held_proof_age() {
    let served = authority(&[test_id("gateway")]).await;
    let replica = replica();
    {
        let heartbeat = served
            .authority
            .lock()
            .unwrap()
            .heartbeat(unix_ms().unwrap())
            .unwrap();
        replica
            .lock()
            .unwrap()
            .apply_heartbeat(&heartbeat, unix_ms().unwrap(), Instant::now())
            .unwrap();
    }
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Address::from(listener.local_addr().unwrap())
    };
    let mut events = start_feed(&served.ca, closed, &replica);

    let event = next(&mut events).await;
    let FeedEvent::Lost { proof_held, reason } = &event else {
        panic!("expected the feed to be lost, got {event:?}");
    };
    assert!(proof_held, "{reason}");
    assert_ne!(
        replica.lock().unwrap().freshness(Instant::now()),
        Freshness::Unverified
    );
}

#[test]
fn gateway_requires_the_previous_revocation_head_before_accepting_freshness() {
    use std::time::Instant;
    use tatarus_revocation_state::{
        revocation::{Authority, Kill, Kind, Selector},
        signing_key_from_seed,
    };
    let world = World::new();
    let file = world.registry_file_at(1);
    let bundle = world.policy_bundle(&world.schema_of(&file), 1);
    let disk = Disk::new(&world, &world.signed_registry(&file), &bundle);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kills");
    Authority::initialize(&path).unwrap();
    let entry = signing_key_from_seed(&[51; 32]).unwrap();
    let fresh = signing_key_from_seed(&[52; 32]).unwrap();
    let keys = (entry.public_key(), fresh.public_key());
    let mut authority = Authority::open(&path, "eu", entry, fresh).unwrap();
    let time = 1_796_309_511_000;
    let old = authority.heartbeat(time).unwrap();
    let kill = authority
        .kill(Kill::operator(
            Selector {
                tenant: "finance".into(),
                kind: Kind::User,
                value: "usr_0123456789abcdef".into(),
            },
            "operator",
            "drill",
        ))
        .unwrap();
    {
        let (inputs, _) = disk.open().unwrap();
        let mut replica = inputs
            .revocation_replica("eu", keys.0.clone(), keys.1.clone())
            .unwrap();
        replica.apply_entry(&kill).unwrap();
    }
    let (inputs, _) = disk.open().unwrap();
    assert!(
        inputs
            .revocation_replica("us", keys.0.clone(), keys.1.clone())
            .is_err()
    );
    let mut replica = inputs.revocation_replica("eu", keys.0, keys.1).unwrap();
    let now = Instant::now();
    assert!(replica.apply_heartbeat(&old, time, now).is_err());
    assert_eq!(
        replica.freshness(now),
        tatarus_revocation::Freshness::Unverified
    );
    replica.apply_entry(&kill).unwrap();
    replica
        .apply_heartbeat(&authority.heartbeat(time + 1).unwrap(), time + 1, now)
        .unwrap();
    assert_eq!(replica.freshness(now), tatarus_revocation::Freshness::Fresh);
}

#[test]
fn staged_policy_remains_retryable_until_live_installation_succeeds_and_accepts_rotated_roots() {
    use tatarus_pap::EngineBundleLoader;

    let world = World::new();
    let v1 = world.registry_file_at(1);
    let b1 = world.policy_bundle(&world.schema_of(&v1), 1);
    let disk = Disk::new(&world, &world.signed_registry(&v1), &b1);
    let (inputs, _loaded) = disk.open().unwrap();

    // Advance Registry + policy bundle to v2 on disk.
    let v2 = world.registry_file_with_more_tools(2);
    let b2 = world.policy_bundle(&world.schema_of(&v2), 2);
    disk.write_registry(&world.signed_registry(&v2));
    disk.write_bundle(&b2);

    // Stage reload and commit ONLY the policy guard (simulating a subsequent
    // Registry commit or Engine swap failure before live installation completes).
    let first = inputs.reload_trust_and_policy_staged(NOW, true).unwrap();
    let staged_policy = first.policy.expect("v2 policy must be staged");
    inputs.commit_policy_guard(&staged_policy, NOW).unwrap();
    // Live installed version is STILL 1 because live publication did not finish.
    assert_eq!(inputs.policy_version(), Some(BundleVersion(1)));

    // Retrying with the exact same on-disk files MUST STILL stage policy v2 (not None!)
    // and idempotently commit + mark installed.
    let retry = inputs.reload_trust_and_policy_staged(NOW, true).unwrap();
    let retry_policy = retry
        .policy
        .expect("uninstalled v2 policy must remain staged on retry");
    inputs.commit_policy(&retry_policy, NOW).unwrap();
    inputs.commit_registry(&retry.trust.registry).unwrap();
    assert_eq!(inputs.policy_version(), Some(BundleVersion(2)));

    // Verify EngineBundleLoader::apply_envelope_with_roots accepts a bundle signed
    // under rotated policy signing keys without mutating roots on a bad signature.
    let dir = TempDir::new().unwrap();
    let state_file = dir.path().join("policy-version");
    let mut loader = EngineBundleLoader::open(domain(), world.roots.clone(), &state_file).unwrap();
    loader.apply_envelope(&b1, NOW).unwrap();

    // Rotate to a new pair of policy signers in a fresh TrustRoots document.
    let rotated_world = World::new();
    let wrong_world = World::new();
    let b2_rotated = rotated_world.policy_bundle(&world.schema_of(&v2), 2);
    // Under old startup roots or unrelated roots, the rotated bundle is refused without mutating state.
    assert!(loader.apply_envelope(&b2_rotated, NOW).is_err());
    assert!(
        loader
            .apply_envelope_with_roots(&b2_rotated, &wrong_world.roots, NOW)
            .is_err()
    );
    assert_eq!(loader.running_version(), Some(BundleVersion(1)));
    // Supplying the rotated trust roots verifies and commits cleanly while preserving rollback state.
    assert!(
        loader
            .apply_envelope_with_roots(&b2_rotated, &rotated_world.roots, NOW)
            .is_ok()
    );
    assert_eq!(loader.running_version(), Some(BundleVersion(2)));
}
