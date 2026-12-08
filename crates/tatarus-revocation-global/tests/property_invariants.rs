//! Property-based security invariants for `tatarus-revocation-global`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use tatarus_core::{Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_revocation_global::{
    ClusterRevocationNode, CrossClusterKillDrill, GlobalRevocationTier, KillDrillSample,
    RevocationTarget,
};

proptest! {
    /// For any set of N >= 3 distinct regions, losing ANY single region preserves
    /// every globally committed revocation entry with zero loss (`DEP-074`, `DEP-207`).
    #[test]
    fn losing_any_single_region_preserves_all_committed_kills(
        extra_regions in 0_usize..4,
        lost_idx in 0_usize..7,
        kill_count in 1_u64..8,
    ) {
        let total = 3_usize.saturating_add(extra_regions);
        let region_names: Vec<String> = (0..total).map(|i| format!("region-{i}")).collect();
        let signer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let mut tier = GlobalRevocationTier::new(region_names.clone(), signer.public_key().clone()).unwrap();
        let mut origin = ClusterRevocationNode::new("origin");
        let now = UnixMillis(1_800_000_000_000);

        for i in 0..kill_count {
            let sub = Subject::parse(&format!("usr_{i:016x}")).unwrap();
            let _ = origin.issue_kill(&mut tier, &signer, RevocationTarget::Principal(sub), now);
        }

        let victim_idx = lost_idx.checked_rem(total).unwrap_or(0);
        if let Some(victim) = region_names.get(victim_idx) {
            tier.simulate_region_loss(victim).unwrap();
        }
        let surviving = tier.authoritative_entries().unwrap();
        prop_assert_eq!(surviving.len(), usize::try_from(kill_count).unwrap_or(0));
    }

    /// Rolling drill percentiles are always monotonic (`p50 <= p95 <= p99 <= max`)
    /// and `passes_five_second_target` holds iff `max_ms <= 5000` (`OPS-086`, `RMP-065`).
    #[test]
    fn kill_drill_percentiles_are_monotonic_and_enforce_5s_ceiling(
        latencies in proptest::collection::vec(0_u64..10_000, 1..50),
    ) {
        let mut drill = CrossClusterKillDrill::new();
        let now = UnixMillis(1_800_000_000_000);
        let max_expected = latencies.iter().copied().max().unwrap_or(0);
        for &ms in &latencies {
            drill.record_sample(KillDrillSample { issued_at: now, max_cluster_latency_ms: ms }, now).unwrap();
        }
        let report = drill.rolling_report(now).unwrap();
        prop_assert!(report.p50_ms <= report.p95_ms);
        prop_assert!(report.p95_ms <= report.p99_ms);
        prop_assert!(report.p99_ms <= report.max_ms);
        prop_assert_eq!(report.max_ms, max_expected);
        prop_assert_eq!(report.passes_five_second_target, max_expected <= 5_000);
    }
}
