//! `DEP-134`, `DEP-135`, `DEP-136`: what a miss does to a call.

use std::collections::BTreeSet;

use tatarus_core::{Reason, Stage, TaintFlags, TaintView, TrustTier};
use tatarus_inspection_service::deadline::Direction;
use tatarus_inspection_service::miss::{
    CallFacts, FastPathOnMiss, MissClass, MissOutcome, PASS_TAINTED, RefuseWhy, SETTING_NAME,
    UnknownSetting, decide_miss,
};

/// A call in none of the six classes: a read-only call to an internal tool.
fn benign() -> CallFacts {
    CallFacts {
        high_impact: false,
        external_egress: false,
        model_route: false,
        memory_write: false,
        destination_tier: Some(TrustTier::new(1).unwrap()),
        mnpi_governed: false,
    }
}

fn clean() -> TaintView {
    TaintView::Known(TaintFlags::CLEAN)
}

fn only(class: MissClass) -> CallFacts {
    let mut facts = benign();
    match class {
        MissClass::HighImpact => facts.high_impact = true,
        MissClass::ExternalEgress => facts.external_egress = true,
        MissClass::ModelRoute => facts.model_route = true,
        MissClass::MemoryWrite => facts.memory_write = true,
        MissClass::PartnerOrUntrustedDestination => {
            facts.destination_tier = Some(TrustTier::new(2).unwrap());
        }
        MissClass::MnpiGoverned => facts.mnpi_governed = true,
    }
    facts
}

fn tier(n: u8) -> Option<TrustTier> {
    Some(TrustTier::new(n).unwrap())
}

#[test]
fn the_benign_call_is_in_none_of_the_six_classes() {
    assert!(benign().strict_classes().is_empty());
}

#[test]
fn each_of_the_six_classes_is_refused_on_a_route_that_passes_on_a_miss() {
    // The verification of DEP-134: pass_tainted on every route, one call of
    // each class, on a tree that is clean.
    for class in MissClass::ALL {
        let outcome = decide_miss(&only(class), Some(FastPathOnMiss::PassTainted), clean());
        assert_eq!(
            outcome,
            MissOutcome::Refuse(RefuseWhy::Class(BTreeSet::from([class]))),
            "{class}"
        );
        assert!(outcome.is_refusal());
        assert_eq!(outcome.taint_delta(), TaintFlags::CLEAN, "{class}");
    }
}

#[test]
fn each_of_the_six_classes_is_refused_on_a_route_that_sets_nothing() {
    for class in MissClass::ALL {
        let outcome = decide_miss(&only(class), None, clean());
        assert_eq!(
            outcome,
            MissOutcome::Refuse(RefuseWhy::Class(BTreeSet::from([class]))),
            "{class}"
        );
    }
}

#[test]
fn the_six_classes_are_the_six_the_specification_names() {
    assert_eq!(MissClass::ALL.len(), 6);
    let names: BTreeSet<&str> = MissClass::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "high_impact",
            "external_egress",
            "model_route",
            "memory_write",
            "partner_or_untrusted_destination",
            "mnpi_governed",
        ])
    );
    assert_eq!(MissClass::HighImpact.to_string(), "high_impact");
}

#[test]
fn a_refusal_is_a_503_with_retry_after_at_the_gate_that_asked() {
    let outcome = decide_miss(&only(MissClass::ModelRoute), None, clean());

    let request = outcome.refusal(Direction::Request).unwrap();
    assert_eq!(request.reason, Reason::DependencyUnavailable);
    assert_eq!(request.http_status(), 503);
    assert!(request.retry_after_secs.is_some());
    assert_eq!(request.stage, Stage::InspectRequest);
    assert!(!request.is_final());

    let response = outcome.refusal(Direction::Response).unwrap();
    assert_eq!(response.http_status(), 503);
    assert!(response.retry_after_secs.is_some());
    assert_eq!(response.stage, Stage::InspectAndRecord);
}

#[test]
fn a_pass_has_no_refusal() {
    let outcome = decide_miss(&benign(), Some(FastPathOnMiss::PassTainted), clean());
    assert_eq!(outcome, MissOutcome::PassUninspected);
    assert!(!outcome.is_refusal());
    assert_eq!(outcome.refusal(Direction::Request), None);
    assert_eq!(outcome.refusal(Direction::Response), None);
}

#[test]
fn a_call_that_is_in_several_classes_names_all_of_them() {
    let facts = CallFacts {
        high_impact: true,
        external_egress: true,
        model_route: true,
        memory_write: true,
        destination_tier: tier(3),
        mnpi_governed: true,
    };
    assert_eq!(
        facts.strict_classes(),
        MissClass::ALL.into_iter().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        decide_miss(&facts, None, clean()),
        MissOutcome::Refuse(RefuseWhy::Class(MissClass::ALL.into_iter().collect()))
    );
}

#[test]
fn a_destination_is_strict_from_tier_2_and_a_missing_tier_is_untrusted() {
    let class = BTreeSet::from([MissClass::PartnerOrUntrustedDestination]);
    for (destination, strict) in [
        (tier(0), false),
        (tier(1), false),
        (tier(2), true),
        (tier(3), true),
        (None, true),
    ] {
        let facts = CallFacts {
            destination_tier: destination,
            ..benign()
        };
        let classes = facts.strict_classes();
        if strict {
            assert_eq!(classes, class, "{destination:?}");
        } else {
            assert!(classes.is_empty(), "{destination:?}");
        }
    }
}

#[test]
fn a_call_in_no_class_on_an_unset_route_is_refused() {
    // DEP-135: a read-only internal call, the setting unset.
    for tree in [
        clean(),
        TaintView::Known(TaintFlags::ALL),
        TaintView::Unknown,
    ] {
        assert_eq!(
            decide_miss(&benign(), None, tree),
            MissOutcome::Refuse(RefuseWhy::RouteDoesNotPass)
        );
    }
}

#[test]
fn a_call_on_a_pass_tainted_route_with_a_clean_tree_passes_and_takes_both_flags() {
    // DEP-136.
    let outcome = decide_miss(&benign(), Some(FastPathOnMiss::PassTainted), clean());
    assert_eq!(outcome, MissOutcome::PassUninspected);
    assert_eq!(
        outcome.taint_delta(),
        TaintFlags {
            untrusted_content: true,
            sensitive_data: true,
        }
    );
}

#[test]
fn a_tree_that_is_not_known_to_be_clean_is_refused_on_a_pass_tainted_route() {
    let views = [
        TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        }),
        TaintView::Known(TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        }),
        TaintView::Known(TaintFlags::ALL),
        TaintView::Assumed,
        TaintView::Unknown,
    ];
    for view in views {
        assert_eq!(
            decide_miss(&benign(), Some(FastPathOnMiss::PassTainted), view),
            MissOutcome::Refuse(RefuseWhy::TreeNotClean),
            "{view:?}"
        );
    }
}

#[test]
fn the_rules_agree_with_a_plain_statement_of_them_for_every_combination() {
    for bits in 0u8..32 {
        for destination in [tier(0), tier(1), tier(2), tier(3), None] {
            for setting in [None, Some(FastPathOnMiss::PassTainted)] {
                for tree in [
                    clean(),
                    TaintView::Known(TaintFlags::ALL),
                    TaintView::Assumed,
                    TaintView::Unknown,
                ] {
                    let facts = CallFacts {
                        high_impact: bits & 1 != 0,
                        external_egress: bits & 2 != 0,
                        model_route: bits & 4 != 0,
                        memory_write: bits & 8 != 0,
                        destination_tier: destination,
                        mnpi_governed: bits & 16 != 0,
                    };
                    let strict = facts.high_impact
                        || facts.external_egress
                        || facts.model_route
                        || facts.memory_write
                        || facts.mnpi_governed
                        || destination.is_none_or(|t| t.get() >= 2);
                    let passes = !strict && setting.is_some() && tree == clean();
                    let outcome = decide_miss(&facts, setting, tree);
                    assert_eq!(
                        outcome == MissOutcome::PassUninspected,
                        passes,
                        "{facts:?} {setting:?} {tree:?}"
                    );
                    assert_eq!(outcome.is_refusal(), !passes);
                }
            }
        }
    }
}

#[test]
fn only_pass_tainted_is_read_from_the_setting() {
    assert_eq!(FastPathOnMiss::from_setting(None), Ok(None));
    assert_eq!(
        FastPathOnMiss::from_setting(Some("pass_tainted")),
        Ok(Some(FastPathOnMiss::PassTainted))
    );
    assert_eq!(PASS_TAINTED, "pass_tainted");
    assert_eq!(SETTING_NAME, "inspection.fastPathOnMiss");
}

#[test]
fn any_other_text_is_an_unknown_setting_never_a_guess() {
    for text in [
        "",
        " ",
        "Pass_Tainted",
        "PASS_TAINTED",
        " pass_tainted",
        "pass_tainted ",
        "pass_tainted\n",
        "pass-tainted",
        "pass",
        "tainted",
        "refuse",
        "pass_tainted\0",
    ] {
        assert_eq!(
            FastPathOnMiss::from_setting(Some(text)),
            Err(UnknownSetting),
            "{text:?}"
        );
    }
}
