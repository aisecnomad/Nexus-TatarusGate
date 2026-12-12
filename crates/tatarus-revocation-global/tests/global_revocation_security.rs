//! Conformance and adversarial security tests for `tatarus-revocation-global`
//! (`RMP-059`, `RMP-065`, `DEP-072`, `DEP-074`, `DEP-206`, `DEP-207`,
//! `DEP-233`, `DEP-234`, `DEP-268`, `OBS-161`, `OPS-026`, `OPS-086`,
//! `OPS-121`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{PersonId, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    CROSS_CLUSTER_DRILL_INTERVAL, ClusterRevocationNode, CrossClusterKillDrill,
    GlobalRevocationTier, GlobalTierError, KillDrillSample, KillPropagationStatus,
    MAX_PENDING_OUTBOX, PartitionDeclaration, PartitionModeController, PartitionModeError,
    ReviewRole, RevocationTarget, sign_partition_declaration, sign_post_use_review,
};

/// The digest of a reconciliation report, as a review cites it (`OPS-121`).
const REPORT: Sha256Digest = Sha256Digest::from_bytes([0x5a; 32]);

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

#[test]
fn a_queued_kill_survives_reopening_the_durable_outbox() {
    let path = std::env::temp_dir().join(format!("tatarus-outbox-{}-024", std::process::id()));
    let _removed = std::fs::remove_file(&path).is_ok();
    let tier_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = GlobalRevocationTier::new(
        [
            "us-east-1".to_owned(),
            "eu-west-1".to_owned(),
            "ap-southeast-1".to_owned(),
        ],
        tier_signer.public_key().clone(),
    )
    .unwrap();
    let target = RevocationTarget::Principal(Subject::parse("usr_0000000000000024").unwrap());
    {
        let mut node = ClusterRevocationNode::new("cluster-ap")
            .with_durable_outbox(&path)
            .unwrap();
        node.set_global_connectivity(false);
        let receipt = node.issue_kill(&mut tier, &tier_signer, target.clone(), T0);
        assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
        assert!(node.outbox_needs_alert());
    }
    let node = ClusterRevocationNode::new("cluster-ap")
        .with_durable_outbox(&path)
        .unwrap();
    assert_eq!(node.pending_outbox_len(), 1);
    assert!(node.outbox_needs_alert());
    let _removed = std::fs::remove_file(&path).is_ok();
}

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
        KillPropagationStatus::LocalOnlyNotYetGlobal
        | KillPropagationStatus::LocalOnlyOutboxFull => panic!("expected GlobalCommitted"),
    };

    // 2. Lose the ENTIRE originating region (`us-east-1`) (`DEP-074`, `DEP-207`, `DEP-233`).
    tier.simulate_region_loss("us-east-1").unwrap();
    assert_eq!(tier.healthy_region_count(), 2);

    // Surviving EU and AP clusters sync immediately with ZERO data loss and ZERO restore time (`DEP-074`, `DEP-207`, `DEP-268`, `RMP-065`).
    let sync_eu_at = T0.plus(Duration::from_millis(850));
    let sync_ap_at = T0.plus(Duration::from_millis(1_420));
    assert_eq!(cluster_eu.sync_from_global(&tier, sync_eu_at).unwrap(), 1);
    assert_eq!(cluster_ap.sync_from_global(&tier, sync_ap_at).unwrap(), 1);
    assert!(cluster_eu.is_listed(&target_tree));
    assert!(cluster_ap.is_listed(&target_tree));
    assert!(cluster_ap.applied_at(seq).unwrap().since(T0) <= Duration::from_secs(5));

    // 3. Nothing lifts or suspends a revocation: the list has no removal and
    // no break-glass input (`OPS-026`). `partition_freshness` shows that
    // `admit` refuses a listed call whatever the freshness or partition mode.
    assert!(cluster_eu.is_listed(&target_tree));
    assert!(cluster_ap.is_listed(&target_tree));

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
    // Still enforced locally on AP immediately.
    assert!(cluster_ap.is_listed(&target_workload));
    // And EU did not receive the local-only kill yet.
    assert!(!cluster_eu.is_listed(&target_workload));
}

#[test]
fn partition_mode_requires_two_distinct_signers_and_tracks_mandatory_review() {
    let op_alice_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let op_bob_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let op_ic_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let op_sec_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let rogue_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();

    let alice = PersonId::parse("person_alice").unwrap();
    let bob = PersonId::parse("person_bob").unwrap();
    let ic = PersonId::parse("person_ic").unwrap();
    let sec = PersonId::parse("person_security").unwrap();

    let mut ctrl = PartitionModeController::new();
    ctrl.register_operator(alice.clone(), op_alice_key.public_key().clone());
    ctrl.register_operator(bob.clone(), op_bob_key.public_key().clone());
    ctrl.register_operator(ic.clone(), op_ic_key.public_key().clone());
    ctrl.register_operator(sec.clone(), op_sec_key.public_key().clone());
    ctrl.grant_review_role(&ic, ReviewRole::IncidentCommander)
        .unwrap();
    ctrl.grant_review_role(&sec, ReviewRole::SecurityReviewer)
        .unwrap();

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

    // 5. Mandatory signed post-use review by independent Incident Commander
    // and Security, dated after the mode ended and citing the reconciliation
    // report (`OPS-121`, `AG-AUD-071`).
    assert!(!ctrl.review_records()[0].is_review_complete());
    assert!(ctrl.outstanding_reviews(T0).is_empty());
    let review_at = decl.expires_at.plus(Duration::from_secs(120));
    assert_eq!(ctrl.outstanding_reviews(review_at).len(), 1);
    let ic_sig = sign_post_use_review(
        ic,
        "incident_commander",
        review_at,
        REPORT,
        &op_ic_key,
        "INC-2026-042",
    )
    .unwrap();
    let sec_sig = sign_post_use_review(
        sec,
        "security_reviewer",
        review_at,
        REPORT,
        &op_sec_key,
        "INC-2026-042",
    )
    .unwrap();
    let rec = ctrl
        .record_post_use_review("INC-2026-042", &ic_sig, &sec_sig, review_at)
        .unwrap();
    assert!(rec.is_review_complete());
    assert_eq!(rec.reconciliation_report, Some(REPORT));
    assert!(ctrl.outstanding_reviews(review_at).is_empty());
}

#[test]
fn cross_cluster_kill_drill_schedules_every_60s_and_reports_rolling_30d_percentiles() {
    let mut drill = CrossClusterKillDrill::new();
    assert!(drill.is_drill_due(T0));

    // Record 100 samples spaced 60 seconds apart, all under 5,000 ms (`OPS-086`, `RMP-065`).
    let mut now = T0;
    for i in 0_u64..100 {
        let latency_ms = 400_u64.saturating_add(i.saturating_mul(25)); // 400 ms .. 2,875 ms
        drill
            .record_sample(
                KillDrillSample {
                    issued_at: now,
                    max_cluster_latency_ms: latency_ms,
                },
                now,
            )
            .unwrap();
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
    drill.record_sample(slow_sample, day_31).unwrap();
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
    assert!(node.is_listed(&sub_target));
}

#[test]
fn offline_outbox_reconciles_bounded_and_partition_rejects_future_overwrite_and_self_review() {
    // 1. `AG-AUD-036`: Offline kills queue in bounded outbox and reconcile to peer clusters once reconnected.
    let tier_signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut tier = GlobalRevocationTier::new(
        [
            "us-east-1".to_owned(),
            "eu-west-1".to_owned(),
            "ap-southeast-1".to_owned(),
        ],
        tier_signer.public_key().clone(),
    )
    .unwrap();
    let mut cluster_ap = ClusterRevocationNode::new("cluster-ap");
    let mut cluster_eu = ClusterRevocationNode::new("cluster-eu");

    cluster_ap.set_global_connectivity(false);
    let offline_target =
        RevocationTarget::Principal(Subject::parse("usr_00000000000000f1").unwrap());
    let receipt = cluster_ap.issue_kill(&mut tier, &tier_signer, offline_target.clone(), T0);
    assert_eq!(receipt.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    assert_eq!(cluster_ap.pending_outbox_len(), 1);
    assert!(!cluster_eu.is_listed(&offline_target));

    // Reconnect and reconcile: offline kill propagates globally and reaches EU!
    cluster_ap.set_global_connectivity(true);
    let reconciled = cluster_ap
        .reconcile_with_global(&mut tier, &tier_signer, T0.plus(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(reconciled, 1);
    assert_eq!(cluster_ap.pending_outbox_len(), 0);
    assert_eq!(
        cluster_eu
            .sync_from_global(&tier, T0.plus(Duration::from_secs(2)))
            .unwrap(),
        1
    );
    assert!(cluster_eu.is_listed(&offline_target));

    // Bounded capacity fails closed with OutboxFull without dropping local enforcement.
    cluster_ap.set_global_connectivity(false);
    for i in 0..MAX_PENDING_OUTBOX {
        let tgt = RevocationTarget::Principal(Subject::parse(&format!("usr_{i:016x}")).unwrap());
        let r = cluster_ap
            .try_issue_kill(
                &mut tier,
                &tier_signer,
                tgt,
                T0.plus(Duration::from_secs(3)),
            )
            .unwrap();
        assert_eq!(r.status, KillPropagationStatus::LocalOnlyNotYetGlobal);
    }
    let overflow_tgt = RevocationTarget::Principal(Subject::parse("usr_ffffffffffffffff").unwrap());
    let overflow_err = cluster_ap
        .try_issue_kill(
            &mut tier,
            &tier_signer,
            overflow_tgt.clone(),
            T0.plus(Duration::from_secs(4)),
        )
        .unwrap_err();
    assert_eq!(overflow_err, GlobalTierError::OutboxFull);
    // Locally still revoked even when global outbox is full!
    assert!(cluster_ap.is_listed(&overflow_tgt));

    // 2. `NTG-SWARM-032` & `AG-AUD-071`: Future declared_at, active partition overwrite, forged/declarer self-review.
    let alice_k = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let bob_k = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let ic_k = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let sec_k = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let alice = PersonId::parse("person_alice").unwrap();
    let bob = PersonId::parse("person_bob").unwrap();
    let ic = PersonId::parse("person_ic").unwrap();
    let sec = PersonId::parse("person_security").unwrap();

    let mut ctrl = PartitionModeController::new();
    ctrl.register_operator(alice.clone(), alice_k.public_key().clone());
    ctrl.register_operator(bob.clone(), bob_k.public_key().clone());
    ctrl.register_operator(ic.clone(), ic_k.public_key().clone());
    ctrl.register_operator(sec.clone(), sec_k.public_key().clone());
    ctrl.grant_review_role(&alice, ReviewRole::IncidentCommander)
        .unwrap();
    ctrl.grant_review_role(&ic, ReviewRole::IncidentCommander)
        .unwrap();
    ctrl.grant_review_role(&sec, ReviewRole::SecurityReviewer)
        .unwrap();

    let future_decl = PartitionDeclaration {
        incident_id: "INC-FUTURE".to_owned(),
        cluster_id: "cluster-eu".to_owned(),
        reason: "future bypass attempt".to_owned(),
        declared_at: T0.plus(Duration::from_secs(60)),
        expires_at: T0.plus(Duration::from_secs(3600)),
    };
    let f_a = sign_partition_declaration(alice.clone(), &alice_k, &future_decl).unwrap();
    let f_b = sign_partition_declaration(bob.clone(), &bob_k, &future_decl).unwrap();
    assert_eq!(
        ctrl.activate_partition_mode(future_decl, &[f_a, f_b], T0),
        Err(PartitionModeError::InvalidValidityWindow)
    );

    let active_decl = PartitionDeclaration {
        incident_id: "INC-ACT-1".to_owned(),
        cluster_id: "cluster-eu".to_owned(),
        reason: "legit partition".to_owned(),
        declared_at: T0,
        expires_at: T0.plus(Duration::from_secs(3600)),
    };
    let a1 = sign_partition_declaration(alice.clone(), &alice_k, &active_decl).unwrap();
    let b1 = sign_partition_declaration(bob.clone(), &bob_k, &active_decl).unwrap();
    ctrl.activate_partition_mode(active_decl, &[a1, b1], T0)
        .unwrap();

    let second_decl = PartitionDeclaration {
        incident_id: "INC-ACT-2".to_owned(),
        cluster_id: "cluster-eu".to_owned(),
        reason: "extend partition before expiry".to_owned(),
        declared_at: T0.plus(Duration::from_secs(60)),
        expires_at: T0.plus(Duration::from_secs(7200)),
    };
    let a2 = sign_partition_declaration(alice.clone(), &alice_k, &second_decl).unwrap();
    let b2 = sign_partition_declaration(bob, &bob_k, &second_decl).unwrap();
    assert_eq!(
        ctrl.activate_partition_mode(second_decl, &[a2, b2], T0.plus(Duration::from_secs(60))),
        Err(PartitionModeError::PartitionAlreadyActive)
    );

    // Declaring operator (`alice`) cannot act as reviewer on her own incident; forged sig rejected.
    let r_at = T0.plus(Duration::from_secs(3_720));
    let alice_review = sign_post_use_review(
        alice,
        "incident_commander",
        r_at,
        REPORT,
        &alice_k,
        "INC-ACT-1",
    )
    .unwrap();
    let sec_review = sign_post_use_review(
        sec.clone(),
        "security_reviewer",
        r_at,
        REPORT,
        &sec_k,
        "INC-ACT-1",
    )
    .unwrap();
    assert_eq!(
        ctrl.record_post_use_review("INC-ACT-1", &alice_review, &sec_review, r_at),
        Err(PartitionModeError::SelfReviewDisallowed)
    );
    let forged_ic =
        sign_post_use_review(ic, "incident_commander", r_at, REPORT, &sec_k, "INC-ACT-1").unwrap();
    assert_eq!(
        ctrl.record_post_use_review("INC-ACT-1", &forged_ic, &sec_review, r_at),
        Err(PartitionModeError::InvalidSignature)
    );

    // 3. Monotonic drill schedule: stale sample does not push `last_drill_at` backwards.
    let mut drill = CrossClusterKillDrill::new();
    drill
        .record_sample(
            KillDrillSample {
                issued_at: T0.plus(Duration::from_secs(120)),
                max_cluster_latency_ms: 500,
            },
            T0.plus(Duration::from_secs(120)),
        )
        .unwrap();
    drill
        .record_sample(
            KillDrillSample {
                issued_at: T0,
                max_cluster_latency_ms: 500,
            },
            T0.plus(Duration::from_secs(120)),
        )
        .unwrap();
    assert!(!drill.is_drill_due(T0.plus(Duration::from_secs(150))));
}
