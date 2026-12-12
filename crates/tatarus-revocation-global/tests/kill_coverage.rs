//! Evidence for RMP-065 uses a fixed membership and real signed global entries.
#![allow(clippy::unwrap_used)]

use tatarus_core::{Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterAdmission, ClusterCall, ClusterDrillError, ClusterDrills, ClusterRevocationNode,
    Freshness, GlobalRevocationTier, KillPropagationStatus, NOT_APPLIED_LATENCY_MS, Operation,
    PartitionModeController, RevocationTarget,
};

fn tier(key: &SigningKey) -> GlobalRevocationTier {
    GlobalRevocationTier::new(
        ["region-a", "region-b", "region-c"].map(String::from),
        key.public_key().clone(),
    )
    .unwrap()
}

fn target(id: u64) -> RevocationTarget {
    RevocationTarget::Principal(Subject::parse(&format!("usr_{id:016}")).unwrap())
}

#[test]
fn a_reissued_sequence_cannot_skip_a_kill_and_refresh_the_node() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut previous = tier(&key);
    let mut restored = tier(&key);
    let mut node = ClusterRevocationNode::new("west");
    previous
        .commit_global_kill(&key, "east", target(1), UnixMillis(1))
        .unwrap();
    restored
        .commit_global_kill(&key, "east", target(2), UnixMillis(2))
        .unwrap();
    node.sync_from_global(&previous, UnixMillis(10)).unwrap();
    assert!(node.sync_from_global(&restored, UnixMillis(20)).is_err());
    assert_eq!(node.global_freshness(UnixMillis(20)), Freshness::Unverified);
    assert!(node.is_listed(&target(1)) && node.is_listed(&target(2)));
    assert_eq!(node.applied_at(1), Some(UnixMillis(10)));
    // An operator must recover the original history before draining the outbox.
    let receipt = node.issue_kill(&mut restored, &key, target(3), UnixMillis(21));
    assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    assert!(
        node.reconcile_with_global(&mut restored, &key, UnixMillis(22))
            .is_err()
    );
    assert_eq!(node.pending_outbox_len(), 1);
    assert_eq!(restored.head_sequence(), 1);
    node.reconcile_with_global(&mut previous, &key, UnixMillis(23))
        .unwrap();
    assert_eq!(node.pending_outbox_len(), 0);
    assert_eq!(node.global_freshness(UnixMillis(23)), Freshness::Fresh);
}

#[test]
fn a_shorter_history_cannot_take_new_kills_from_a_node_that_saw_more() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut previous = tier(&key);
    let mut empty = tier(&key);
    let mut node = ClusterRevocationNode::new("west");
    node.issue_kill(&mut previous, &key, target(1), UnixMillis(1));
    let receipt = node.issue_kill(&mut empty, &key, target(2), UnixMillis(2));
    assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    assert_eq!(empty.head_sequence(), 0);
    assert!(node.is_listed(&target(2)));
    assert!(node.sync_from_global(&empty, UnixMillis(4)).is_err());
    assert_eq!(node.global_freshness(UnixMillis(4)), Freshness::Unverified);
}

const ROSTER: [&str; 3] = ["east", "west", "north"];

#[test]
fn every_origin_and_other_cluster_pair_contributes_to_the_percentiles() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut monitor = ClusterDrills::new(&global, ROSTER).unwrap();
    let partitions = PartitionModeController::new();
    let mut nodes = ROSTER.map(ClusterRevocationNode::new);
    assert!(monitor.report(UnixMillis(1000)).is_none());
    for (index, origin) in ROSTER.iter().enumerate() {
        let issued = UnixMillis(1000 + i64::try_from(index).unwrap() * 6000);
        for node in &mut nodes {
            node.sync_from_global(&global, issued).unwrap();
        }
        let subjects = [target(10 + u64::try_from(index).unwrap())];
        let call = ClusterCall {
            targets: &subjects,
            operation: Operation::ReadOnly,
            tree: None,
        };
        let (entry, _) = global
            .commit_global_kill(&key, origin, subjects[0].clone(), issued)
            .unwrap();
        for (node, delay) in nodes.iter_mut().zip([10, 40, 5000]) {
            assert_eq!(
                node.admit(&call, &partitions, issued),
                ClusterAdmission::Allowed
            );
            let now = UnixMillis(issued.0 + delay);
            node.sync_from_global(&global, now).unwrap();
            assert_eq!(
                node.admit(&call, &partitions, now),
                ClusterAdmission::Revoked
            );
        }
        let now = UnixMillis(issued.0 + 5000);
        monitor
            .record(&global, entry.sequence, &nodes, now)
            .unwrap();
        let report = monitor.report(now).unwrap();
        assert_eq!(report.passes_five_second_target, index == 2);
        assert_eq!(
            monitor.record(&global, entry.sequence, &nodes, now),
            Err(ClusterDrillError::Chronology)
        );
    }
    // Six observations (10, 10, 40, 40, 5000, 5000). A percentile of
    // the three per-round maxima would incorrectly report 5000 here.
    let report = monitor.report(UnixMillis(18_000)).unwrap();
    assert_eq!((report.drills, report.pairs, report.missing), (3, 6, 0));
    assert_eq!(
        (report.p50_ms, report.p99_ms, report.max_ms),
        (40, 5000, 5000)
    );
    assert!(!monitor.report(UnixMillis(182_000)).unwrap().continuous);
    assert!(monitor.report(UnixMillis(31 * 86_400_000)).is_none());
}

#[test]
fn a_fork_a_missing_destination_and_an_impossible_clock_cannot_improve_the_report() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut fork = tier(&key);
    let mut monitor = ClusterDrills::new(&global, ROSTER).unwrap();
    for names in [vec!["east"], vec!["east", "east"], vec!["east", " EAST "]] {
        assert!(ClusterDrills::new(&global, names).is_err());
    }
    let mut west = ClusterRevocationNode::new("west");
    let mut north = ClusterRevocationNode::new("north");
    let start = UnixMillis(100);
    let end = UnixMillis(5101);
    global
        .commit_global_kill(&key, "east", target(1), start)
        .unwrap();
    // Same key, target and sequence. The signed timestamp differs.
    fork.commit_global_kill(&key, "east", target(1), UnixMillis(99))
        .unwrap();
    north.sync_from_global(&fork, UnixMillis(200)).unwrap();
    west.sync_from_global(&global, end).unwrap();
    assert_eq!(
        monitor.record(&global, 1, [&west, &west], end),
        Err(ClusterDrillError::Membership)
    );
    assert_eq!(
        monitor.record(&global, 1, [&west], UnixMillis(50)),
        Err(ClusterDrillError::Chronology)
    );
    assert!(monitor.report(end).is_none());
    monitor.record(&global, 1, [&west, &north], end).unwrap();
    assert_eq!(
        monitor.record(&fork, 1, [&north], end),
        Err(ClusterDrillError::History)
    );
    let report = monitor.report(end).unwrap();
    assert_eq!((report.pairs, report.missing), (2, 1));
    assert_eq!(
        (report.p50_ms, report.p99_ms),
        (5001, NOT_APPLIED_LATENCY_MS)
    );
    global
        .commit_global_kill(&key, "east", target(2), UnixMillis(60_100))
        .unwrap();
    west.sync_from_global(&global, UnixMillis(60_099)).unwrap();
    monitor
        .record(&global, 2, [&west], UnixMillis(65_101))
        .unwrap();
    let report = monitor.report(UnixMillis(65_101)).unwrap();
    assert_eq!((report.pairs, report.missing), (4, 3));
    assert!(!report.passes_five_second_target);
}

#[test]
fn the_slowest_pair_fails_even_without_any_missing_evidence() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut monitor = ClusterDrills::new(&global, ["east", "west"]).unwrap();
    for (id, origin, peer, latency) in [(1, "east", "west", 5000), (2, "west", "east", 5001)] {
        let mut node = ClusterRevocationNode::new(peer);
        global
            .commit_global_kill(&key, origin, target(id), UnixMillis(1))
            .unwrap();
        let now = UnixMillis(1 + latency);
        node.sync_from_global(&global, now).unwrap();
        monitor.record(&global, id, [&node], now).unwrap();
    }
    let report = monitor.report(UnixMillis(5002)).unwrap();
    assert!(report.continuous);
    assert_eq!((report.missing, report.max_ms), (0, 5001));
    assert!(!report.passes_five_second_target);
    global.simulate_region_loss("region-a").unwrap();
    global.simulate_region_loss("region-b").unwrap();
    assert_eq!(
        monitor.record(&global, 2, [], UnixMillis(5003)),
        Err(ClusterDrillError::History)
    );
}

#[test]
fn rolling_reports_cannot_use_future_observations_or_rewind_after_eviction() {
    let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut global = tier(&key);
    let mut monitor = ClusterDrills::new(&global, ["east", "west"]).unwrap();
    let applied = UnixMillis(50);
    for (id, origin, peer) in [(1, "east", "west"), (2, "west", "east")] {
        global
            .commit_global_kill(&key, origin, target(id), UnixMillis(1))
            .unwrap();
        let mut node = ClusterRevocationNode::new(peer);
        node.sync_from_global(&global, applied).unwrap();
        monitor.record(&global, id, [&node], applied).unwrap();
    }
    // At t=49 both kills have been issued but neither has been applied yet.
    assert!(monitor.report(UnixMillis(49)).is_none());
    assert!(monitor.report(applied).unwrap().passes_five_second_target);

    global
        .commit_global_kill(&key, "east", target(3), UnixMillis(60))
        .unwrap();
    monitor.record(&global, 3, [], UnixMillis(70)).unwrap();
    assert_eq!(monitor.report(UnixMillis(70)).unwrap().missing, 1);
    assert!(monitor.report(UnixMillis(31 * 86_400_000)).is_none());
    global
        .commit_global_kill(&key, "east", target(4), UnixMillis(80))
        .unwrap();
    assert_eq!(
        monitor.record(&global, 4, [], UnixMillis(90)),
        Err(ClusterDrillError::Chronology)
    );
}
