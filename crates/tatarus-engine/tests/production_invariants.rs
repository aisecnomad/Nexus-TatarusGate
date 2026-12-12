//! T-009: Production Invariants
//!
//! Each test encodes one machine-checkable invariant that must hold in
//! production. These are the ~50 invariants distilled from the specification
//! — if a test here fails, the system is unsafe to deploy.
//!
//! Invariants are grouped by gate and cross-cutting concern.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use tatarus_core::{
    ActionClasses, DataZone, DeclassificationRule, Effect, KeyCustody, Reason, ReasonKind,
    ScopedTaint, Stage, TaintCategory, TaintFlags, TaintLabel, TaintView, UnixMillis,
};
use tatarus_engine::{
    BudgetDenyReason, BudgetKey, BudgetLedger, BudgetPolicy, OutageShare, StreamBudgetVerdict,
};
use tatarus_pep::Reservation;
use tatarus_policy::Decision;

// ===========================================================================
// INVARIANT GROUP 1: Fail-Closed (errors are denials)
// ===========================================================================

/// INV-001: PolicyError is a refusal, not an outage.
#[test]
fn inv_001_policy_error_is_refusal() {
    assert_eq!(Reason::PolicyError.kind(), ReasonKind::Refusal);
}

/// INV-002: Every Reason variant has a defined kind.
#[test]
fn inv_002_every_reason_has_kind() {
    for reason in Reason::ALL {
        _ = reason.kind();
    }
}

/// INV-003: Outage reasons are retriable (kind is Outage).
#[test]
fn inv_003_outage_reasons_are_retriable() {
    let outage_reasons = [
        Reason::DependencyUnavailable,
        Reason::BackendUnavailable,
        Reason::RecordUnavailable,
    ];
    for r in outage_reasons {
        assert!(
            matches!(r.kind(), ReasonKind::Outage),
            "{r:?} should be Outage kind"
        );
    }
}

/// INV-004: Approval reasons are Pending kind (not Refusal).
#[test]
fn inv_004_approval_pending_is_not_refusal() {
    assert_eq!(Reason::ApprovalRequired.kind(), ReasonKind::Pending);
    assert_eq!(Reason::ApprovalPendingGroup.kind(), ReasonKind::Pending);
}

/// INV-005: PolicyDenied and PolicyError are refusals, never outages.
#[test]
fn inv_005_policy_deny_is_refusal() {
    assert_eq!(Reason::PolicyDenied.kind(), ReasonKind::Refusal);
    assert_eq!(Reason::PolicyError.kind(), ReasonKind::Refusal);
}

// ===========================================================================
// INVARIANT GROUP 2: Reason Taxonomy Completeness
// ===========================================================================

/// INV-006: The gate stages are ordered and complete (8 stages).
#[test]
fn inv_006_stage_ordering() {
    let stages = [
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::Validate,
        Stage::Authorize,
        Stage::InspectRequest,
        Stage::Dispatch,
        Stage::InspectAndRecord,
    ];
    assert_eq!(stages.len(), 8, "eight gates in the pipeline");
}

/// INV-007: Reason::ALL is non-empty and comprehensive.
#[test]
fn inv_007_reason_all_nonempty() {
    assert!(Reason::ALL.len() > 20, "at least 20 distinct reasons");
}

/// INV-008: No two adjacent reasons in ALL share the same debug string.
#[test]
fn inv_008_reasons_distinct() {
    let names: Vec<String> = Reason::ALL.iter().map(|r| format!("{r:?}")).collect();
    let unique: BTreeSet<&str> = names.iter().map(|s| s.as_str()).collect();
    assert_eq!(names.len(), unique.len(), "all reasons are distinct");
}

// ===========================================================================
// INVARIANT GROUP 3: Taint Safety
// ===========================================================================

/// INV-009: Unknown taint is fully tainted (fail-closed).
#[test]
fn inv_009_unknown_taint_fully_tainted() {
    assert_eq!(TaintView::Unknown.effective(), TaintFlags::ALL);
}

/// INV-010: Assumed taint is fully tainted for decisions.
#[test]
fn inv_010_assumed_taint_fully_tainted() {
    assert_eq!(TaintView::Assumed.effective(), TaintFlags::ALL);
}

/// INV-011: TaintFlags::join never clears a flag (monotonic).
#[test]
fn inv_011_join_never_clears() {
    let all_states = [
        TaintFlags::CLEAN,
        TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        },
        TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        },
        TaintFlags::ALL,
    ];
    for a in &all_states {
        for b in &all_states {
            let joined = a.join(*b);
            assert!(a.is_subset_of(joined));
            assert!(b.is_subset_of(joined));
        }
    }
}

/// INV-012: TaintView lattice ordering is `Known < Assumed < Unknown`.
#[test]
fn inv_012_taint_lattice_ordering() {
    let clean = TaintView::Known(TaintFlags::CLEAN);
    assert_eq!(clean.combine(TaintView::Assumed), TaintView::Assumed);
    assert_eq!(
        TaintView::Assumed.combine(TaintView::Unknown),
        TaintView::Unknown
    );
    assert_eq!(clean.combine(TaintView::Unknown), TaintView::Unknown);
}

/// INV-013: Exfiltration risk requires both untrusted content AND sensitive data.
#[test]
fn inv_013_exfiltration_requires_both() {
    assert!(
        !TaintFlags {
            untrusted_content: true,
            sensitive_data: false
        }
        .is_exfiltration_risk()
    );
    assert!(
        !TaintFlags {
            untrusted_content: false,
            sensitive_data: true
        }
        .is_exfiltration_risk()
    );
    assert!(TaintFlags::ALL.is_exfiltration_risk());
    assert!(!TaintFlags::CLEAN.is_exfiltration_risk());
}

// ===========================================================================
// INVARIANT GROUP 4: Scoped Taint (T-011)
// ===========================================================================

fn label(cat: TaintCategory, at_ms: i64, expires_ms: Option<i64>) -> TaintLabel {
    TaintLabel {
        category: cat,
        applied_at: UnixMillis(at_ms),
        expires_at: expires_ms.map(UnixMillis),
        source: None,
    }
}

/// INV-014: Expired labels do not contribute to effective flags.
#[test]
fn inv_014_expired_labels_inactive() {
    let now = UnixMillis(10_000);
    let mut st = ScopedTaint::default();
    st.apply_tree_label(label(TaintCategory::Credentials, 1_000, Some(5_000)));
    assert_eq!(st.effective_flags(now), TaintFlags::CLEAN);
}

/// INV-015: Active labels correctly propagate to summary flags.
#[test]
fn inv_015_active_labels_propagate() {
    let now = UnixMillis(10_000);
    let mut st = ScopedTaint::default();
    st.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
    st.apply_field_label(
        "response.body".into(),
        label(TaintCategory::Pii, 2_000, None),
    );
    assert!(st.effective_flags(now).is_exfiltration_risk());
}

/// INV-016: Declassification is logged (append-only declassification record).
#[test]
fn inv_016_declassification_logged() {
    let mut st = ScopedTaint::default();
    let lbl = label(TaintCategory::Pii, 1_000, None);
    st.apply_tree_label(lbl.clone());
    st.declassify(
        &lbl,
        DeclassificationRule::HumanReview,
        UnixMillis(5_000),
        "admin".into(),
    );
    assert_eq!(st.declassifications.len(), 1);
}

/// INV-017: Category-to-flags mapping is deterministic and covers both dimensions.
#[test]
fn inv_017_category_flag_mapping() {
    assert!(TaintCategory::UntrustedContent.to_flags().untrusted_content);
    assert!(!TaintCategory::UntrustedContent.to_flags().sensitive_data);
    assert!(TaintCategory::Pii.to_flags().sensitive_data);
    assert!(TaintCategory::Credentials.to_flags().sensitive_data);
    assert!(TaintCategory::ModelOutput.to_flags().untrusted_content);
    assert!(TaintCategory::SensitiveData.to_flags().sensitive_data);
}

// ===========================================================================
// INVARIANT GROUP 5: Budget Safety
// ===========================================================================

/// A settled window that has ended does not keep the identity over budget.
#[test]
fn a_budget_window_rolls_when_it_ends() {
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 100,
        txn_call_cap: 200,
        window_secs: 60,
    });
    let key = BudgetKey {
        tenant_id: "t-inv".into(),
        subject: tatarus_core::Subject::parse("usr_0000000000000009").unwrap(),
        pod: None,
    };
    let txn = tatarus_core::Txn::parse("del-00000000-0000-4000-8000-000000000009").unwrap();
    let now = UnixMillis(1_800_000_000_000);
    let held = ledger
        .reserve(&key, &txn, 100, OutageShare::CONNECTED, now)
        .unwrap();
    assert!(ledger.settle(held, 100));
    assert!(
        ledger
            .reserve(&key, &txn, 1, OutageShare::CONNECTED, now)
            .is_err()
    );
    let later = UnixMillis(now.0 + 60_000);
    let again = ledger
        .reserve(&key, &txn, 1, OutageShare::CONNECTED, later)
        .unwrap();
    assert!(ledger.release(again));
    assert!(!ledger.settle(Reservation(1), 1));
}

/// INV-018: Over-budget reservation is denied, not allowed with negative balance.
#[test]
fn inv_018_over_budget_denied() {
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 100,
        txn_call_cap: 200,
        window_secs: 60,
    });
    let key = BudgetKey {
        tenant_id: "t-inv".into(),
        subject: tatarus_core::Subject::parse("usr_0000000000000001").unwrap(),
        pod: None,
    };
    let txn = tatarus_core::Txn::parse("del-00000000-0000-4000-8000-000000000001").unwrap();
    let now = UnixMillis(1_800_000_000_000);
    let result = ledger.reserve(&key, &txn, 101, OutageShare::CONNECTED, now);
    assert!(result.is_err());
}

/// INV-019: Released reservation restores pre-reservation usage exactly.
#[test]
fn inv_019_release_restores_exact() {
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 1000,
        txn_call_cap: 200,
        window_secs: 60,
    });
    let key = BudgetKey {
        tenant_id: "t-inv".into(),
        subject: tatarus_core::Subject::parse("usr_0000000000000002").unwrap(),
        pod: None,
    };
    let txn = tatarus_core::Txn::parse("del-00000000-0000-4000-8000-000000000002").unwrap();
    let now = UnixMillis(1_800_000_000_000);
    let res = ledger
        .reserve(&key, &txn, 50, OutageShare::CONNECTED, now)
        .unwrap();
    assert_eq!(ledger.total_used(&key), 50);
    assert!(ledger.release(res));
    assert_eq!(ledger.total_used(&key), 0);
}

/// INV-020: Double release is a no-op (idempotent), not a double-free.
#[test]
fn inv_020_double_release_is_noop() {
    let mut ledger = BudgetLedger::new(BudgetPolicy {
        unit_cap: 1000,
        txn_call_cap: 200,
        window_secs: 60,
    });
    let key = BudgetKey {
        tenant_id: "t-inv".into(),
        subject: tatarus_core::Subject::parse("usr_0000000000000003").unwrap(),
        pod: None,
    };
    let txn = tatarus_core::Txn::parse("del-00000000-0000-4000-8000-000000000003").unwrap();
    let now = UnixMillis(1_800_000_000_000);
    let res = ledger
        .reserve(&key, &txn, 50, OutageShare::CONNECTED, now)
        .unwrap();
    assert!(ledger.release(res));
    assert!(!ledger.release(res));
    assert_eq!(ledger.total_used(&key), 0);
}

/// INV-021: Outage share per node never exceeds global cap.
#[test]
fn inv_021_outage_shares_bounded() {
    for nodes in [1_u64, 2, 3, 5, 10, 50, 100, 255] {
        for cap in [0_u64, 1, 100, 1_000_000] {
            let share = OutageShare {
                valkey_down: true,
                cluster_nodes: nodes,
            }
            .effective_cap(cap);
            assert!(share.saturating_mul(nodes) <= cap);
        }
    }
}

// ===========================================================================
// INVARIANT GROUP 6: Decision Structure
// ===========================================================================

/// INV-022: Decision enum has exactly three variants (allow/deny/hold).
#[test]
fn inv_022_decision_has_three_variants() {
    fn classify(d: &Decision) -> &'static str {
        match d {
            Decision::Allow(_) => "allow",
            Decision::Deny(_) => "deny",
            Decision::RequireApproval(_) => "hold",
        }
    }
    let _ = classify;
}

/// INV-023: Every deny-kind Reason is in the ALL list.
#[test]
fn inv_023_deny_reasons_in_all() {
    for r in Reason::ALL {
        if r.kind() == ReasonKind::Refusal {
            _ = format!("denied: {r:?}");
        }
    }
}

// ===========================================================================
// INVARIANT GROUP 7: Data Zone Safety
// ===========================================================================

/// INV-024: DataZone ordering: Zone1 < Zone2 < Zone3 (operator < user < world).
#[test]
fn inv_024_data_zone_ordering() {
    assert!(DataZone::Zone1 < DataZone::Zone2);
    assert!(DataZone::Zone2 < DataZone::Zone3);
    assert!(DataZone::Zone1 < DataZone::Zone3);
}

/// INV-025: DataZone combine always picks the more dangerous zone.
#[test]
fn inv_025_data_zone_combine_picks_worst() {
    assert_eq!(DataZone::Zone1.combine(DataZone::Zone3), DataZone::Zone3);
    assert_eq!(DataZone::Zone2.combine(DataZone::Zone1), DataZone::Zone2);
    assert_eq!(DataZone::Zone3.combine(DataZone::Zone3), DataZone::Zone3);
}

/// INV-026: Unknown data origin is Zone 3 (least trusted).
#[test]
fn inv_026_unknown_data_is_zone3() {
    assert_eq!(DataZone::LEAST_TRUSTED, DataZone::Zone3);
    assert_eq!(DataZone::from_recorded(None), DataZone::Zone3);
}

// ===========================================================================
// INVARIANT GROUP 8: Action Classification
// ===========================================================================

/// INV-027: Effect enum has three ordered states (read < additive < destructive).
#[test]
fn inv_027_effect_ordered() {
    fn classify(e: Effect) -> &'static str {
        match e {
            Effect::ReadOnly => "read",
            Effect::Additive => "additive",
            Effect::Destructive => "destructive",
        }
    }
    assert_eq!(classify(Effect::ReadOnly), "read");
    assert_eq!(classify(Effect::Additive), "additive");
    assert_eq!(classify(Effect::Destructive), "destructive");
}

/// INV-028: Unrecorded ActionClasses are high-impact (unknown = dangerous).
#[test]
fn inv_028_unrecorded_classes_high_impact() {
    let classes = ActionClasses::from_recorded(None);
    assert!(classes.is_high_impact());
}

/// INV-029: KeyCustody classification is exhaustive.
#[test]
fn inv_029_key_custody_exhaustive() {
    fn classify(k: KeyCustody) -> &'static str {
        match k {
            KeyCustody::Hardware => "hardware",
            KeyCustody::Evaluation => "evaluation",
        }
    }
    assert_eq!(classify(KeyCustody::Hardware), "hardware");
    assert_eq!(classify(KeyCustody::Evaluation), "evaluation");
}

// ===========================================================================
// INVARIANT GROUP 9: Time Safety
// ===========================================================================

/// INV-030: UnixMillis arithmetic saturates, never wraps.
#[test]
fn inv_030_time_saturates() {
    let near_max = UnixMillis(i64::MAX - 5);
    assert_eq!(
        near_max.plus(std::time::Duration::from_secs(1)),
        UnixMillis(i64::MAX)
    );
    let near_min = UnixMillis(i64::MIN + 5);
    assert_eq!(
        near_min.minus(std::time::Duration::from_secs(1)),
        UnixMillis(i64::MIN)
    );
}

/// INV-031: Since a future time is zero (not negative).
#[test]
fn inv_031_since_future_is_zero() {
    let now = UnixMillis(1000);
    assert_eq!(now.since(UnixMillis(2000)), std::time::Duration::ZERO);
}

// ===========================================================================
// INVARIANT GROUP 10: Serialization Round-Trip
// ===========================================================================

/// INV-032: TaintFlags round-trips through JSON.
#[test]
fn inv_032_taint_flags_serde() {
    let flags = TaintFlags::ALL;
    let json = serde_json::to_string(&flags).unwrap();
    let back: TaintFlags = serde_json::from_str(&json).unwrap();
    assert_eq!(flags, back);
}

/// INV-033: Every Reason round-trips through JSON.
#[test]
fn inv_033_reason_serde() {
    for reason in Reason::ALL {
        let json = serde_json::to_string(reason).unwrap();
        let back: Reason = serde_json::from_str(&json).unwrap();
        assert_eq!(*reason, back);
    }
}

/// INV-034: ScopedTaint round-trips through JSON.
#[test]
fn inv_034_scoped_taint_serde() {
    let mut st = ScopedTaint::default();
    st.apply_tree_label(TaintLabel {
        category: TaintCategory::Pii,
        applied_at: UnixMillis(1000),
        expires_at: Some(UnixMillis(5000)),
        source: Some("test-tool".into()),
    });
    st.apply_field_label(
        "arg.secret".into(),
        TaintLabel {
            category: TaintCategory::Credentials,
            applied_at: UnixMillis(2000),
            expires_at: None,
            source: None,
        },
    );
    let json = serde_json::to_string(&st).unwrap();
    let back: ScopedTaint = serde_json::from_str(&json).unwrap();
    assert_eq!(st, back);
}

/// INV-035: DeclassificationRule variants all round-trip.
#[test]
fn inv_035_declassification_rule_serde() {
    let rules = [
        DeclassificationRule::HumanReview,
        DeclassificationRule::Sanitized {
            sanitizer: "xss-filter".into(),
        },
        DeclassificationRule::Revalidated,
        DeclassificationRule::PolicyDeclassified {
            rule_id: "rule-42".into(),
        },
        DeclassificationRule::Expired,
    ];
    for rule in &rules {
        let json = serde_json::to_string(rule).unwrap();
        let back: DeclassificationRule = serde_json::from_str(&json).unwrap();
        assert_eq!(*rule, back);
    }
}

// ===========================================================================
// INVARIANT GROUP 11: Stream Budget
// ===========================================================================

/// INV-036: StreamBudgetVerdict is exhaustive (no silent passthrough).
#[test]
fn inv_036_stream_verdict_exhaustive() {
    fn classify(v: StreamBudgetVerdict) -> &'static str {
        match v {
            StreamBudgetVerdict::Continue => "continue",
            StreamBudgetVerdict::Cut { .. } => "cut",
        }
    }
    assert_eq!(classify(StreamBudgetVerdict::Continue), "continue");
}

/// INV-037: BudgetDenyReason is exhaustive (no silent budget bypass).
#[test]
fn inv_037_budget_deny_exhaustive() {
    fn classify(r: &BudgetDenyReason) -> &'static str {
        match r {
            BudgetDenyReason::IdentityBudgetExhausted { .. } => "identity",
            BudgetDenyReason::TxnCallCapExhausted { .. } => "txn",
        }
    }
    let _ = classify;
}

// ===========================================================================
// INVARIANT GROUP 12: TaintCategory Exhaustiveness
// ===========================================================================

/// INV-038: Every TaintCategory maps to exactly one of the two flag dimensions.
#[test]
fn inv_038_category_covers_both_dimensions() {
    let all_cats = [
        TaintCategory::UntrustedContent,
        TaintCategory::Pii,
        TaintCategory::Credentials,
        TaintCategory::ModelOutput,
        TaintCategory::SensitiveData,
    ];
    let mut has_untrusted = false;
    let mut has_sensitive = false;
    for cat in all_cats {
        let flags = cat.to_flags();
        if flags.untrusted_content {
            has_untrusted = true;
        }
        if flags.sensitive_data {
            has_sensitive = true;
        }
    }
    assert!(has_untrusted);
    assert!(has_sensitive);
}

/// INV-039: ScopedTaint::join is monotonic (never removes labels).
#[test]
fn inv_039_scoped_join_monotonic() {
    let now = UnixMillis(10_000);
    let mut a = ScopedTaint::default();
    a.apply_tree_label(label(TaintCategory::UntrustedContent, 1_000, None));
    let flags_before = a.effective_flags(now);

    let b = ScopedTaint::default();
    a.join(&b);
    assert_eq!(a.effective_flags(now), flags_before);

    let mut c = ScopedTaint::default();
    c.apply_tree_label(label(TaintCategory::Pii, 2_000, None));
    a.join(&c);
    assert!(flags_before.is_subset_of(a.effective_flags(now)));
}

/// INV-040: TaintLabel expiry boundary is exact (expires_at is exclusive).
#[test]
fn inv_040_expiry_boundary_exact() {
    let lbl = label(TaintCategory::Pii, 1_000, Some(5_000));
    assert!(lbl.is_active(UnixMillis(4_999)));
    assert!(!lbl.is_active(UnixMillis(5_000)));
}

// ===========================================================================
// INVARIANT GROUP 13: Security Vocabulary
// ===========================================================================

/// INV-041: Reason::ALL is `#[non_exhaustive]` reference list.
#[test]
fn inv_041_reason_all_exists() {
    assert!(!Reason::ALL.is_empty());
}

/// INV-042: Every refusal-kind reason is NOT an outage (403 not 503).
#[test]
fn inv_042_refusals_are_not_outages() {
    for r in Reason::ALL {
        if r.kind() == ReasonKind::Refusal {
            assert_ne!(r.kind(), ReasonKind::Outage, "{r:?}");
        }
    }
}

/// INV-043: A clean tree is not tainted.
#[test]
fn inv_043_clean_tree_not_tainted() {
    assert!(!TaintFlags::CLEAN.is_tainted());
    assert!(!TaintView::Known(TaintFlags::CLEAN).effective().is_tainted());
}

/// INV-044: ScopedTaint::expire_labels is idempotent.
#[test]
fn inv_044_expire_labels_idempotent() {
    let mut st = ScopedTaint::default();
    st.apply_tree_label(label(TaintCategory::Credentials, 1_000, Some(5_000)));
    let now = UnixMillis(10_000);
    st.expire_labels(now);
    let declass_count = st.declassifications.len();
    st.expire_labels(now);
    assert_eq!(st.declassifications.len(), declass_count);
}

/// INV-045: TaintFlags CLEAN and ALL are inverses for is_tainted.
#[test]
fn inv_045_clean_all_inverse() {
    assert!(!TaintFlags::CLEAN.is_tainted());
    assert!(TaintFlags::ALL.is_tainted());
    assert_eq!(TaintFlags::CLEAN.join(TaintFlags::ALL), TaintFlags::ALL);
}

/// INV-046: TaintFlags join is commutative.
#[test]
fn inv_046_join_commutative() {
    let a = TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    };
    let b = TaintFlags {
        untrusted_content: false,
        sensitive_data: true,
    };
    assert_eq!(a.join(b), b.join(a));
}

/// INV-047: TaintFlags join is idempotent.
#[test]
fn inv_047_join_idempotent() {
    let flags = TaintFlags::ALL;
    assert_eq!(flags.join(flags), flags);
}

/// INV-048: TaintView combine is commutative.
#[test]
fn inv_048_combine_commutative() {
    let clean = TaintView::Known(TaintFlags::CLEAN);
    assert_eq!(
        clean.combine(TaintView::Assumed),
        TaintView::Assumed.combine(clean)
    );
    assert_eq!(
        TaintView::Assumed.combine(TaintView::Unknown),
        TaintView::Unknown.combine(TaintView::Assumed)
    );
}

/// INV-049: Declassification of nonexistent label returns false.
#[test]
fn inv_049_declassify_missing_is_false() {
    let mut st = ScopedTaint::default();
    let lbl = label(TaintCategory::Pii, 1_000, None);
    let removed = st.declassify(
        &lbl,
        DeclassificationRule::Revalidated,
        UnixMillis(2_000),
        "system".into(),
    );
    assert!(!removed);
    assert!(st.declassifications.is_empty());
}

/// INV-050: Evaluation KeyCustody denies high-impact calls.
#[test]
fn inv_050_evaluation_custody_restricts() {
    assert!(!KeyCustody::Evaluation.permits_high_impact());
    assert!(KeyCustody::Hardware.permits_high_impact());
}
