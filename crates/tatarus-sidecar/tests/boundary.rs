//! The runtime boundary checks against real files: a correct layout passes,
//! and each condition fails on its own for the wrong uid, the wrong mode, a
//! changed ruleset, or a missing claim.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use tatarus_sidecar::{
    BoundaryCondition, BoundaryProbe, EgressRule, RulesetSpec, check_runtime, render_ruleset,
    ruleset_digest,
};

struct Layout {
    _dir: tempfile::TempDir,
    credentials: std::path::PathBuf,
    ruleset: std::path::PathBuf,
    expected: tatarus_core::Sha256Digest,
    me: u32,
}

fn layout() -> Layout {
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    fs::create_dir(&credentials).unwrap();
    fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700)).unwrap();
    // The directory was just created by this process, so its owner is this
    // process's uid.
    let me = fs::metadata(dir.path()).unwrap().uid();
    let rules = vec![EgressRule::new("api.example.com".to_owned(), Some(443))];
    let text = render_ruleset(&RulesetSpec {
        agent_uid: me.wrapping_add(1),
        sidecar_uid: me,
        listen_port: 15_001,
        rules: &rules,
    })
    .unwrap();
    let ruleset = dir.path().join("ruleset.nft");
    fs::write(&ruleset, &text).unwrap();
    Layout {
        _dir: dir,
        credentials,
        ruleset,
        expected: ruleset_digest(&text),
        me,
    }
}

impl Layout {
    fn probe(&self) -> BoundaryProbe<'_> {
        BoundaryProbe {
            process_uid: self.me,
            sidecar_uid: self.me,
            agent_uid: self.me.wrapping_add(1),
            exclusive_credentials: true,
            credential_dir: &self.credentials,
            ruleset_path: &self.ruleset,
            expected_ruleset: &self.expected,
        }
    }
}

fn unmet(probe: &BoundaryProbe<'_>) -> Vec<BoundaryCondition> {
    let report = check_runtime(probe);
    assert_eq!(
        report.failures().len(),
        report.verdict().unmet().len(),
        "{report:?}"
    );
    report.verdict().unmet().to_vec()
}

#[test]
fn a_correct_layout_is_a_boundary() {
    let layout = layout();
    let report = check_runtime(&layout.probe());
    assert!(report.is_boundary(), "{report:?}");
    assert!(report.failures().is_empty());
}

#[test]
fn wrong_process_uid_fails_identity() {
    let layout = layout();
    let mut probe = layout.probe();
    probe.process_uid = layout.me.wrapping_add(7);
    assert_eq!(unmet(&probe), vec![BoundaryCondition::SeparateIdentity]);
}

#[test]
fn agent_and_sidecar_sharing_a_uid_fails_identity() {
    let layout = layout();
    let mut probe = layout.probe();
    probe.agent_uid = layout.me;
    assert_eq!(unmet(&probe), vec![BoundaryCondition::SeparateIdentity]);
}

#[test]
fn credential_directory_mode_other_than_0700_fails_credentials() {
    let layout = layout();
    for mode in [0o750, 0o755, 0o777, 0o600, 0o000] {
        fs::set_permissions(&layout.credentials, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            unmet(&layout.probe()),
            vec![BoundaryCondition::ExclusiveCredentials],
            "mode {mode:o}"
        );
    }
    fs::set_permissions(&layout.credentials, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(unmet(&layout.probe()).is_empty());
}

#[test]
fn missing_or_non_directory_credentials_fail() {
    let layout = layout();
    let mut probe = layout.probe();
    let missing = layout.credentials.join("absent");
    probe.credential_dir = &missing;
    assert_eq!(unmet(&probe), vec![BoundaryCondition::ExclusiveCredentials]);
    let file = layout.credentials.join("file");
    fs::write(&file, b"x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
    probe.credential_dir = &file;
    assert_eq!(unmet(&probe), vec![BoundaryCondition::ExclusiveCredentials]);
}

#[test]
fn an_unclaimed_credential_condition_fails() {
    let layout = layout();
    let mut probe = layout.probe();
    probe.exclusive_credentials = false;
    assert_eq!(unmet(&probe), vec![BoundaryCondition::ExclusiveCredentials]);
}

#[test]
fn a_changed_or_missing_ruleset_fails_network_isolation() {
    let layout = layout();
    let original = fs::read(&layout.ruleset).unwrap();
    let mut changed = original.clone();
    changed.extend_from_slice(b"# one more line\n");
    fs::write(&layout.ruleset, &changed).unwrap();
    let report = check_runtime(&layout.probe());
    assert_eq!(
        report.verdict().unmet(),
        &[BoundaryCondition::NetworkIsolation]
    );
    assert!(report.failures()[0].detail.contains("SHA-256"));

    fs::remove_file(&layout.ruleset).unwrap();
    assert_eq!(
        unmet(&layout.probe()),
        vec![BoundaryCondition::NetworkIsolation]
    );

    fs::write(&layout.ruleset, &original).unwrap();
    assert!(unmet(&layout.probe()).is_empty());
}

#[test]
fn an_oversized_ruleset_is_not_read() {
    let layout = layout();
    let big = vec![b'#'; usize::try_from(tatarus_sidecar::MAX_RULESET_BYTES).unwrap() + 1];
    fs::write(&layout.ruleset, &big).unwrap();
    let report = check_runtime(&layout.probe());
    assert_eq!(
        report.verdict().unmet(),
        &[BoundaryCondition::NetworkIsolation]
    );
    assert!(report.failures()[0].detail.contains("larger than"));
}

#[test]
fn every_condition_can_fail_at_once() {
    let layout = layout();
    let missing = Path::new("/nonexistent/tatarus-sidecar-test");
    let probe = BoundaryProbe {
        process_uid: layout.me,
        sidecar_uid: layout.me,
        agent_uid: layout.me,
        exclusive_credentials: false,
        credential_dir: missing,
        ruleset_path: missing,
        expected_ruleset: &layout.expected,
    };
    let report = check_runtime(&probe);
    assert!(!report.is_boundary());
    assert_eq!(report.failures().len(), 3);
    assert!(report.verdict().met().is_empty());
}
