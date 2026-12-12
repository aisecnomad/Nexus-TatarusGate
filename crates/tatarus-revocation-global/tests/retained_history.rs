//! Recovery must preserve the exact history behind observed denials.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use tatarus_core::{Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterAdmission, ClusterCall, ClusterRevocationNode, Freshness, GlobalRevocationTier,
    GlobalTierError, KillPropagationStatus, Operation, PartitionModeController, RevocationTarget,
};

fn tier(key: &SigningKey) -> GlobalRevocationTier {
    GlobalRevocationTier::new(["a", "b", "c"].map(String::from), key.public_key().clone()).unwrap()
}
fn target(n: u64) -> RevocationTarget {
    RevocationTarget::Principal(Subject::parse(&format!("usr_{n:016}")).unwrap())
}
fn open(path: &Path) -> ClusterRevocationNode {
    ClusterRevocationNode::new("west")
        .with_durable_outbox(path)
        .unwrap()
}
fn admit(node: &ClusterRevocationNode, id: u64) -> ClusterAdmission {
    node.admit(
        &ClusterCall {
            targets: &[target(id)],
            operation: Operation::ReadOnly,
            tree: None,
        },
        &PartitionModeController::new(),
        UnixMillis(30),
    )
}

#[test]
fn queued_kill_still_denies_after_restart_and_a_full_sync_before_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut node = open(&path);
    node.set_global_connectivity(false);
    node.try_issue_kill(&mut global, &key, target(1), UnixMillis(5))
        .unwrap();
    drop(node);
    let mut node = open(&path);
    node.sync_from_global(&global, UnixMillis(10)).unwrap();
    assert_eq!(admit(&node, 2), ClusterAdmission::Allowed);
    assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
    assert_eq!(node.pending_outbox_len(), 1);
}

#[test]
fn restart_refuses_a_rewritten_or_shorter_prefix_after_read_write_or_reconcile() {
    for mode in ["read", "write", "reconcile"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue");
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut global = tier(&key);
        let mut shorter = tier(&key);
        let mut different = tier(&key);
        different
            .commit_global_kill(&key, "west", target(2), UnixMillis(1))
            .unwrap();
        let mut node = open(&path);
        if mode == "read" {
            global
                .commit_global_kill(&key, "west", target(1), UnixMillis(1))
                .unwrap();
            node.sync_from_global(&global, UnixMillis(2)).unwrap();
        } else {
            node.set_global_connectivity(mode == "write");
            node.try_issue_kill(&mut global, &key, target(1), UnixMillis(1))
                .unwrap();
            if mode == "reconcile" {
                node.set_global_connectivity(true);
                node.reconcile_with_global(&mut global, &key, UnixMillis(2))
                    .unwrap();
            }
        }
        drop(node);
        let mut node = open(&path);
        assert_eq!(node.global_freshness(UnixMillis(3)), Freshness::Unverified);
        assert_eq!(
            node.sync_from_global(&different, UnixMillis(3)),
            Err(GlobalTierError::HistoryMismatch),
            "{mode}"
        );
        assert_eq!(
            node.sync_from_global(&shorter, UnixMillis(4)),
            Err(GlobalTierError::HistoryMismatch)
        );
        assert_eq!(
            node.issue_kill(&mut shorter, &key, target(3), UnixMillis(5))
                .status,
            KillPropagationStatus::LocalOnlyNotYetGlobal
        );
        assert_eq!(shorter.head_sequence(), 0);
        assert!(
            node.reconcile_with_global(&mut different, &key, UnixMillis(6))
                .is_err()
        );
        assert_eq!(different.head_sequence(), 1);
        assert_eq!(
            admit(&node, 4),
            ClusterAdmission::Stale(Freshness::Unverified)
        );
        assert_eq!(node.pending_outbox_len(), 1);
        node.reconcile_with_global(&mut global, &key, UnixMillis(7))
            .unwrap();
        assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
        assert_eq!(admit(&node, 3), ClusterAdmission::Revoked);
        assert_eq!(admit(&node, 4), ClusterAdmission::Allowed);
        assert_eq!(node.pending_outbox_len(), 0);
    }
}

#[test]
fn conflicting_denials_survive_recovery_without_becoming_global_kills() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    global
        .commit_global_kill(&key, "east", target(1), UnixMillis(1))
        .unwrap();
    let mut conflict = tier(&key);
    for id in 2..=5 {
        conflict
            .commit_global_kill(&key, "east", target(id), UnixMillis(2))
            .unwrap();
    }
    let mut node = open(&path);
    node.sync_from_global(&global, UnixMillis(3)).unwrap();
    assert_eq!(
        node.sync_from_global(&conflict, UnixMillis(4)),
        Err(GlobalTierError::HistoryMismatch)
    );
    assert_eq!(node.applied_at(2), None);
    drop(node);

    let mut node = open(&path);
    assert_eq!(admit(&node, 2), ClusterAdmission::Revoked);
    assert!(!node.outbox_needs_alert());
    node.reconcile_with_global(&mut global, &key, UnixMillis(5))
        .unwrap();
    assert_eq!(global.head_sequence(), 1);
    assert_eq!(node.applied_at(2), None);
    assert_eq!(admit(&node, 2), ClusterAdmission::Revoked);
    assert_eq!(admit(&node, 6), ClusterAdmission::Allowed);

    // An independent request may commit directly or wait in the outbox.
    node.try_issue_kill(&mut global, &key, target(3), UnixMillis(6))
        .unwrap();
    node.set_global_connectivity(false);
    node.try_issue_kill(&mut global, &key, target(4), UnixMillis(7))
        .unwrap();
    global
        .commit_global_kill(&key, "east", target(5), UnixMillis(8))
        .unwrap();
    node.set_global_connectivity(true);
    node.sync_from_global(&global, UnixMillis(9)).unwrap();
    drop(node);

    let mut node = open(&path);
    assert_eq!(admit(&node, 2), ClusterAdmission::Revoked);
    assert_eq!(admit(&node, 4), ClusterAdmission::Revoked);
    assert_eq!(node.pending_outbox_len(), 1);
    // Targets 3 and 5 now come from the original signed history on replay.
    assert!(!node.is_listed(&target(3)));
    assert!(!node.is_listed(&target(5)));
    node.reconcile_with_global(&mut global, &key, UnixMillis(10))
        .unwrap();
    assert_eq!(global.head_sequence(), 4);
    assert!(!node.outbox_needs_alert());
    for id in 1..=5 {
        assert_eq!(admit(&node, id), ClusterAdmission::Revoked);
    }
}

#[test]
fn another_writer_cluster_or_stale_queue_cannot_replace_a_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut node = open(&path);
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
    let previous = fs::read(&path).unwrap();
    node.try_issue_kill(&mut global, &key, target(1), UnixMillis(1))
        .unwrap();
    drop(node);
    assert!(
        ClusterRevocationNode::new("east")
            .with_durable_outbox(&path)
            .is_err()
    );
    fs::write(&path, &previous).unwrap();
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
    fs::remove_file(&path).unwrap();
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
}

#[test]
fn recovery_selects_only_the_guarded_generation_across_an_interrupted_rename() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let staged = dir.path().join("queue.next");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut node = open(&path);
    let old = fs::read(&path).unwrap();
    node.set_global_connectivity(false);
    node.try_issue_kill(&mut global, &key, target(1), UnixMillis(1))
        .unwrap();
    drop(node);
    // The new file was flushed and the guard advanced, but rename did not land.
    fs::rename(&path, &staged).unwrap();
    fs::write(&path, &old).unwrap();
    let mut node = open(&path);
    assert!(!staged.exists());
    assert!(node.is_listed(&target(1)));
    node.reconcile_with_global(&mut global, &key, UnixMillis(3))
        .unwrap();
    drop(node);

    // A partially written next file cannot supersede the current checkpoint.
    fs::write(&staged, b"history-v1\t2").unwrap();
    let mut node = open(&path);
    assert!(!staged.exists());
    assert!(!node.outbox_needs_alert());
    assert_eq!(node.applied_at(1), None);
    assert_eq!(node.last_global_sync(), None);
    assert_eq!(node.global_head(), 0);
    node.sync_from_global(&global, UnixMillis(4)).unwrap();
    assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
    assert_eq!(node.applied_at(1), Some(UnixMillis(4)));
    drop(node);
    fs::remove_file(dir.path().join("queue.checkpoint")).unwrap();
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
}

#[test]
fn failed_persistence_never_acknowledges_or_refreshes_even_after_disk_repair() {
    for online in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue");
        let staged = dir.path().join("queue.next");
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut global = tier(&key);
        let mut node = open(&path);
        node.sync_from_global(&global, UnixMillis(1)).unwrap();
        assert_eq!(admit(&node, 2), ClusterAdmission::Allowed);
        fs::create_dir(&staged).unwrap();
        node.set_global_connectivity(online);
        assert_eq!(
            node.try_issue_kill(&mut global, &key, target(1), UnixMillis(2)),
            Err(GlobalTierError::OutboxUnreadable)
        );
        assert!(node.outbox_needs_alert());
        assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
        assert_eq!(
            admit(&node, 2),
            ClusterAdmission::Stale(Freshness::Unverified)
        );
        node.set_global_connectivity(true);
        fs::remove_dir(&staged).unwrap();
        assert_eq!(
            node.sync_from_global(&global, UnixMillis(3)),
            Err(GlobalTierError::OutboxUnreadable)
        );
        assert_eq!(
            node.reconcile_with_global(&mut global, &key, UnixMillis(3)),
            Err(GlobalTierError::OutboxUnreadable)
        );
        assert_eq!(
            node.issue_kill(&mut global, &key, target(3), UnixMillis(4))
                .status,
            KillPropagationStatus::StorageFailure
        );
        assert_eq!(global.head_sequence(), u64::from(online));
    }
}

#[test]
fn partial_delivery_recovers_without_recommitting_the_same_signed_kill() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let staged = dir.path().join("queue.next");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut node = open(&path);
    node.set_global_connectivity(false);
    node.try_issue_kill(&mut global, &key, target(1), UnixMillis(1))
        .unwrap();
    node.set_global_connectivity(true);
    fs::create_dir(&staged).unwrap();
    assert_eq!(
        node.reconcile_with_global(&mut global, &key, UnixMillis(2)),
        Err(GlobalTierError::OutboxUnreadable)
    );
    assert_eq!(global.head_sequence(), 1);
    drop(node);
    fs::remove_dir(&staged).unwrap();
    let mut node = open(&path);
    assert_eq!(node.pending_outbox_len(), 1);
    node.reconcile_with_global(&mut global, &key, UnixMillis(3))
        .unwrap();
    assert_eq!(global.head_sequence(), 1);
    assert!(!node.outbox_needs_alert());
    assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
}

#[test]
fn upgrade_keeps_legacy_pending_and_overflow_denials_and_validates_each_entry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let one = "pending\tprincipal\tusr_0000000000000001\t1\n";
    let two = "overflow\tprincipal\tusr_0000000000000002\t2\n";
    for bad in [
        format!("{one}{one}"),
        one.replace("pending", "conflict"),
        one.trim_end().to_owned(),
        format!("{one}\n"),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(
            ClusterRevocationNode::new("west")
                .with_durable_outbox(&path)
                .is_err()
        );
    }
    fs::write(&path, format!("{one}{two}")).unwrap();
    drop(open(&path));
    let mut node = open(&path);
    assert_eq!(node.pending_outbox_len(), 1);
    assert_eq!(node.overflow_len(), 1);
    node.sync_from_global(&global, UnixMillis(3)).unwrap();
    assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
    assert_eq!(admit(&node, 2), ClusterAdmission::Revoked);
    global
        .commit_global_kill(&key, "east", target(1), UnixMillis(1))
        .unwrap();
    global
        .commit_global_kill(&key, "west", target(2), UnixMillis(1))
        .unwrap();
    node.reconcile_with_global(&mut global, &key, UnixMillis(4))
        .unwrap();
    assert_eq!(global.head_sequence(), 4);
    assert!(!node.outbox_needs_alert());
}

#[test]
fn failed_checkpoint_at_the_end_of_a_read_cannot_publish_freshness() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut node = open(&path);
    node.sync_from_global(&global, UnixMillis(1)).unwrap();
    global
        .commit_global_kill(&key, "east", target(1), UnixMillis(2))
        .unwrap();
    let stage = dir.path().join("queue.next");
    fs::write(&stage, "other data").unwrap();
    assert_eq!(
        node.sync_from_global(&global, UnixMillis(3)),
        Err(GlobalTierError::OutboxUnreadable)
    );
    assert_eq!(node.last_global_sync(), None);
    assert!(node.outbox_needs_alert());
    assert_eq!(admit(&node, 1), ClusterAdmission::Revoked);
    assert_eq!(
        admit(&node, 2),
        ClusterAdmission::Stale(Freshness::Unverified)
    );
    drop(node);
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
    assert_eq!(fs::read_to_string(&stage).unwrap(), "other data");
}

#[cfg(unix)]
#[test]
fn refuses_shared_directories_and_linked_payloads() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
    assert!(!path.exists());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let other = dir.path().join("other");
    fs::write(&other, "").unwrap();
    symlink(&other, &path).unwrap();
    assert!(
        ClusterRevocationNode::new("west")
            .with_durable_outbox(&path)
            .is_err()
    );
    assert_eq!(fs::read_to_string(&other).unwrap(), "");
    fs::remove_file(&path).unwrap();
    drop(open(&path));
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
}
