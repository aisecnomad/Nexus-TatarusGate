//! Conformance and adversarial security tests for `tatarus-revocation-global`
//! (`RMP-059`, `RMP-065`, `DEP-072`, `DEP-074`, `DEP-206`, `DEP-207`,
//! `DEP-233`, `DEP-234`, `DEP-268`, `OBS-161`, `OPS-026`, `OPS-086`,
//! `OPS-121`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{PersonId, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    CROSS_CLUSTER_DRILL_INTERVAL, ClusterRevocationNode, CrossClusterKillDrill,
    GlobalRevocationTier, GlobalTierError, KillDrillSample, KillPropagationStatus,
    PartitionDeclaration, PartitionModeController, PartitionModeError, RevocationTarget,
    sign_partition_declaration,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

#[test]
fn requires_three_regions_survives_whole_region_loss_and_flags_local_only_kills() {
    let tier_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    // Fewer than 3 distinct regions is REFUSED (`DEP-206`).
    assert_eq!(
        GlobalRevocationTier::new(
            ["us-east-1".to_owned(), "eu-west-1".to_owned()],
            tier_signer.public_key().clone(),
        )
        .unwrap_err(),
        GlobalTierError::InsufficientRegions
    );

    // 3 distinct regions succeeds (`DEP-206`).
    let mut tier = GlobalRevocationTier::new(
        [
            "us-east-1".to_owned(),
            "eu-west-1".to_owned(),
            "ap-southeast-1".to_owned(),
        ],
        tier_signer.public_key().clone(),
    )
    .unwrap();
    assert_eq!(tier.region_count(), 3);
    assert_eq!(tier.quorum_size(), 2);

    let mut cluster_us = ClusterRevocationNode::new("cluster-us");
    let mut cluster_eu = ClusterRevocationNode::new("cluster-eu");
    let mut cluster_ap = ClusterRevocationNode::new("cluster-ap");

    let target_tree =
        RevocationTarget::Tree(Txn::parse("del-00000000-0000-4000-8000-000000000101").unwrap());
    let target_workload = RevocationTarget::Workload(
        SpiffeId::parse("spiffe://corp.example/ns/agents/sa/compromised").unwrap(),
    );

    // 1. Issue kill in US cluster -> committed globally across 3 regions (`DEP-072`, `DEP-233`, `RMP-059`).
    let receipt_global = cluster_us.issue_kill(&mut tier, &tier_signer, target_tree.clone(), T0);
    let seq = match receipt_global.status {
        KillPropagationStatus::GlobalCommitted {
            sequence,
            committed_regions,
        } => {
            assert_eq!(committed_regions, 3);
            sequence
        }
        KillPropagationStatus::LocalOnlyNotYetGlobal => panic!("expected GlobalCommitted"),
    };

    // 2. Lose the ENTIRE originating region (`us-east-1`) (`DEP-074`, `DEP-207`, `DEP-233`).
    tier.simulate_region_loss("us-east-1").unwrap();
    assert_eq!(tier.healthy_region_count(), 2);

    // Surviving EU and AP clusters sync immediately with ZERO data loss and ZERO restore time (`DEP-074`, `DEP-207`, `DEP-268`, `RMP-065`).
    let sync_eu_at = T0.plus(Duration::from_millis(850));
    let sync_ap_at = T0.plus(Duration::from_millis(1_420));
    assert_eq!(cluster_eu.sync_from_global(&tier, sync_eu_at).unwrap(), 1);
    assert_eq!(cluster_ap.sync_from_global(&tier, sync_ap_at).unwrap(), 1);
    assert!(cluster_eu.is_revoked(&target_tree, false));
    assert!(cluster_ap.is_revoked(&target_tree, false));
    assert!(cluster_ap.applied_at(seq).unwrap().since(T0) <= Duration::from_secs(5));

    // 3. Break-glass bypass NEVER lifts or suspends a revocation (`OPS-026`).
    assert!(cluster_eu.is_revoked(&target_tree, true));
    assert!(cluster_ap.is_revoked(&target_tree, true));

    // 4. Cut AP cluster off from global tier and issue a local kill: MUST be flagged `LocalOnlyNotYetGlobal` at issue time (`DEP-234`, `RMP-059`).
    cluster_ap.set_global_connectivity(false);
    let receipt_local = cluster_ap.issue_kill(
        &mut tier,
        &tier_signer,
        target_workload.clone(),
        T0.plus(Duration::from_secs(10)),
    );
    assert_eq!(
        receipt_local.status,
        KillPropagationStatus::LocalOnlyNotYetGlobal
    );
    // Still enforced locally on AP immediately, even under bypass!
    assert!(cluster_ap.is_revoked(&target_workload, true));
    // And EU did not receive the local-only kill yet.
    assert!(!cluster_eu.is_revoked(&target_workload, false));
}

#[test]
fn partition_mode_requires_two_distinct_signers_and_tracks_mandatory_review() {
    let op_alice_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let op_bob_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let rogue_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    let alice = PersonId::parse("person_alice").unwrap();
    let bob = PersonId::parse("person_bob").unwrap();
    let ic = PersonId::parse("person_ic").unwrap();
    let sec = PersonId::parse("person_security").unwrap();

    let mut ctrl = PartitionModeController::new();
    ctrl.register_operator(alice.clone(), op_alice_key.public_key().clone());
    ctrl.register_operator(bob.clone(), op_bob_key.public_key().clone());

    let decl = PartitionDeclaration {
        incident_id: "INC-2026-042".to_owned(),
        cluster_id: "cluster-ap".to_owned(),
        reason: "Subsea fiber cut isolating ap-southeast-1 from global tier".to_owned(),
        declared_at: T0,
        expires_at: T0.plus(Duration::from_secs(3_600)),
    };

    let sig_alice = sign_partition_declaration(alice.clone(), &op_alice_key, &decl).unwrap();
    let sig_bob = sign_partition_declaration(bob.clone(), &op_bob_key, &decl).unwrap();
    let sig_rogue = sign_partition_declaration(alice.clone(), &rogue_key, &decl).unwrap();

    // 1. Single signer -> REFUSED (`OBS-161`).
    assert_eq!(
        ctrl.activate_partition_mode(decl.clone(), std::slice::from_ref(&sig_alice), T0),
        Err(PartitionModeError::InsufficientDistinctSigners { verified: 1 })
    );
    assert!(!ctrl.is_in_partition_mode("cluster-ap", T0));

    // 2. Duplicate signature by the SAME person -> REFUSED (`OBS-161`).
    assert_eq!(
        ctrl.activate_partition_mode(decl.clone(), &[sig_alice.clone(), sig_alice.clone()], T0),
        Err(PartitionModeError::InsufficientDistinctSigners { verified: 1 })
    );

    // 3. Forged / mismatched signer key -> REFUSED.
    assert_eq!(
        ctrl.activate_partition_mode(decl.clone(), &[sig_rogue, sig_bob.clone()], T0),
        Err(PartitionModeError::InvalidSignature)
    );

    // 4. Two DISTINCT authorized people -> partition mode activated (`OBS-161`, `RMP-059`).
    ctrl.activate_partition_mode(decl.clone(), &[sig_alice, sig_bob], T0)
        .unwrap();
    assert!(ctrl.is_in_partition_mode("cluster-ap", T0.plus(Duration::from_secs(60))));
    // Automatically expires after declared window.
    assert!(!ctrl.is_in_partition_mode("cluster-ap", T0.plus(Duration::from_secs(3_601))));

    // 5. Mandatory post-use review by Incident Commander and Security (`OPS-121`).
    assert!(!ctrl.review_records()[0].is_review_complete());
    let rec = ctrl
        .record_post_use_review("INC-2026-042", ic, sec)
        .unwrap();
    assert!(rec.is_review_complete());
}

#[test]
fn cross_cluster_kill_drill_schedules_every_60s_and_reports_rolling_30d_percentiles() {
    let mut drill = CrossClusterKillDrill::new();
    assert!(drill.is_drill_due(T0));

    // Record 100 samples spaced 60 seconds apart, all under 5,000 ms (`OPS-086`, `RMP-065`).
    let mut now = T0;
    for i in 0_u64..100 {
        let latency_ms = 400_u64.saturating_add(i.saturating_mul(25)); // 400 ms .. 2,875 ms
        drill.record_sample(
            KillDrillSample {
                issued_at: now,
                max_cluster_latency_ms: latency_ms,
            },
            now,
        );
        // Not due again until 60s elapse (`OPS-086`).
        assert!(!drill.is_drill_due(now.plus(Duration::from_secs(59))));
        assert!(drill.is_drill_due(now.plus(CROSS_CLUSTER_DRILL_INTERVAL)));
        now = now.plus(CROSS_CLUSTER_DRILL_INTERVAL);
    }

    let report = drill.rolling_report(now).unwrap();
    assert_eq!(report.sample_count, 100);
    assert!(report.passes_five_second_target);
    assert!(report.p99_ms <= 5_000);
    assert!(report.p50_ms <= report.p95_ms);
    assert!(report.p95_ms <= report.p99_ms);

    // Old samples > 30 days drop out of the rolling window (`OPS-086`).
    let day_31 = now.plus(Duration::from_secs(31 * 86_400));
    assert!(drill.rolling_report(day_31).is_none());

    // A slow kill > 5,000 ms fails the 5-second target (`RMP-065`, `DEP-268`).
    let slow_sample = KillDrillSample {
        issued_at: day_31,
        max_cluster_latency_ms: 5_200,
    };
    assert!(!slow_sample.meets_five_second_gate());
    drill.record_sample(slow_sample, day_31);
    let slow_report = drill.rolling_report(day_31).unwrap();
    assert!(!slow_report.passes_five_second_target);

    // Ensure Subject target variant works end-to-end too.
    let sub_target = RevocationTarget::Principal(Subject::parse("usr_0000000000000042").unwrap());
    let mut node = ClusterRevocationNode::new("cluster-check");
    let tier_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = GlobalRevocationTier::new(
        ["r1".to_owned(), "r2".to_owned(), "r3".to_owned()],
        tier_signer.public_key().clone(),
    )
    .unwrap();
    let _ = node.issue_kill(&mut tier, &tier_signer, sub_target.clone(), T0);
    assert!(node.is_revoked(&sub_target, true));
}
