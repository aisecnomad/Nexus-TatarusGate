//! Integration tests for the bundle crate.

#[cfg(test)]
mod canary_tests {
    use tatarus_core::Txn;
    use tatarus_policy::BundleVersion;

    use crate::canary::{CanaryPercent, CanaryState, selects_candidate};

    fn test_txn(index: u64) -> Txn {
        Txn::parse(&format!(
            "del-{:08x}-0000-4000-8000-{:012x}",
            index, index
        ))
        .unwrap()
    }

    #[test]
    fn zero_percent_never_selects_candidate() {
        let percent = CanaryPercent::ZERO;
        for i in 0..100 {
            assert!(!selects_candidate(&test_txn(i), percent));
        }
    }

    #[test]
    fn full_percent_always_selects_candidate() {
        let percent = CanaryPercent::FULL;
        for i in 0..100 {
            assert!(selects_candidate(&test_txn(i), percent));
        }
    }

    #[test]
    fn deterministic_selection() {
        let percent = CanaryPercent::new(5_000).unwrap();
        let txn = test_txn(42);
        let first = selects_candidate(&txn, percent);
        for _ in 0..10 {
            assert_eq!(selects_candidate(&txn, percent), first);
        }
    }

    #[test]
    fn percent_rejects_above_10000() {
        assert!(CanaryPercent::new(10_001).is_none());
        assert!(CanaryPercent::new(u16::MAX).is_none());
    }

    #[test]
    fn percent_accepts_boundaries() {
        assert_eq!(CanaryPercent::new(0).unwrap().basis_points(), 0);
        assert_eq!(CanaryPercent::new(10_000).unwrap().basis_points(), 10_000);
        assert!(CanaryPercent::new(0).unwrap().is_zero());
        assert!(CanaryPercent::new(10_000).unwrap().is_full());
    }

    #[test]
    fn canary_state_lifecycle() {
        let mut state = CanaryState::new(BundleVersion(1), BundleVersion(2));
        assert!(state.percent.is_zero());
        assert!(!state.paused);

        let pct_10 = CanaryPercent::new(1_000).unwrap();
        let pct_50 = CanaryPercent::new(5_000).unwrap();

        assert!(state.advance(pct_10));
        assert_eq!(state.percent.basis_points(), 1_000);

        assert!(!state.advance(pct_10));

        assert!(state.advance(pct_50));
        assert_eq!(state.percent.basis_points(), 5_000);

        state.pause();
        assert!(state.paused);
        assert!(!state.advance(CanaryPercent::FULL));

        state.resume();
        assert!(!state.paused);
        assert!(state.advance(CanaryPercent::FULL));

        state.rollback();
        assert!(state.percent.is_zero());
    }

    #[test]
    fn canary_promote() {
        let mut state = CanaryState::new(BundleVersion(1), BundleVersion(2));
        state.pause();
        state.promote();
        assert!(state.percent.is_full());
        assert!(!state.paused);
    }

    #[test]
    fn approximate_distribution_at_50_percent() {
        let percent = CanaryPercent::new(5_000).unwrap();
        let mut candidate_count: u64 = 0;
        let total: u64 = 1_000;
        for i in 0..total {
            if selects_candidate(&test_txn(i), percent) {
                candidate_count = candidate_count.saturating_add(1);
            }
        }
        #[expect(clippy::cast_possible_truncation)]
        let rate = candidate_count as f64 / total as f64;
        assert!(
            (0.35..=0.65).contains(&rate),
            "expected ~50% but got {rate:.2}"
        );
    }
}

#[cfg(test)]
mod shadow_tests {
    use crate::shadow::ShadowSummary;

    #[test]
    fn empty_summary() {
        let summary = ShadowSummary::default();
        assert_eq!(summary.total, 0);
        assert_eq!(summary.disagreement_rate(), 0.0);
    }
}

#[cfg(test)]
mod manifest_tests {
    use tatarus_policy::BundleVersion;

    use crate::manifest::{BundleManifest, PublicationRecord};

    #[test]
    fn manifest_round_trips_through_serde() {
        let manifest = BundleManifest {
            annotation_semantics: 1,
            version: BundleVersion(42),
            owner: "finance".to_owned(),
            policies: r#"@id("allow") permit (principal, action, resource);"#.to_owned(),
        };
        let json = serde_json::to_string(&manifest).unwrap();
        let parsed: BundleManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn manifest_rejects_unknown_fields() {
        let json = r#"{"annotation_semantics":1,"version":1,"owner":"platform","policies":"","extra":"bad"}"#;
        assert!(serde_json::from_str::<BundleManifest>(json).is_err());
    }

    #[test]
    fn publication_record_round_trips() {
        let record = PublicationRecord {
            bundle_digest: "abc123".to_owned(),
            version: BundleVersion(7),
            owner: "platform".to_owned(),
            supersedes: Some(BundleVersion(6)),
        };
        let json = serde_json::to_string(&record).unwrap();
        let parsed: PublicationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, record);
    }

    #[test]
    fn publication_record_without_supersedes() {
        let record = PublicationRecord {
            bundle_digest: "def456".to_owned(),
            version: BundleVersion(1),
            owner: "hr".to_owned(),
            supersedes: None,
        };
        let json = serde_json::to_string(&record).unwrap();
        assert!(!json.contains("null") || json.contains("\"supersedes\":null"));
        let parsed: PublicationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, record);
    }
}
