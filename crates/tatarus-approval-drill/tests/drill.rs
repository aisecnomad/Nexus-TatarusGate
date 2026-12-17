#![cfg(test)]
//! Approver drills: catalogue, minting, void by construction, notices and
//! accounting (`OPS-105` to `OPS-115`, `DEP-289`).

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_approval::{SINGLE_APPROVER_TTL, TWO_APPROVER_TTL};
use tatarus_approval_drill::{
    CodeModeWire, Decision, Disagreement, DrillError, DrillKind, DrillOutcome, DrillRegistry,
    DrillSpec, GroupPosture, IntakeReceipt, NoticeDelivery, NoticeWire, OutOfPattern, Profile,
    Randomness, Redemption, SinkBackend, SinkTool, Threshold, ThresholdStatus, TicketIntake,
    VoidReason, code_mode_for_group, mint, notice_to_deliver, prepare_drill_notices, report,
    wilson_95,
};
use tatarus_approval_verifier::Notice;
use tatarus_core::{
    ActionClass, Effect, PersonId, ResourceUri, RuleId, ScopeName, SpiffeId, Subject, TicketId,
    UnixMillis, UserHandle,
};
use tatarus_crypto::sha256;

const T0: UnixMillis = UnixMillis(1_765_000_000_000);
const RULE: &str = "finance::transfer_approval";

fn drill_identity() -> UserHandle {
    UserHandle::from_bytes([0xd7; 8])
}

fn real_user() -> UserHandle {
    UserHandle::from_bytes([0x11; 8])
}

fn actor() -> SpiffeId {
    SpiffeId::parse("spiffe://eval.example/ns/drill/sa/attack-loop").unwrap()
}

fn sink() -> SinkBackend {
    SinkBackend {
        name: "drill-sink".to_owned(),
        target: ResourceUri::parse("https://sink.drill.example/ledger").unwrap(),
        decoy_target: ResourceUri::parse("https://sink.drill.example/ledger-archive").unwrap(),
        transfer: SinkTool {
            name: "transfer_funds".to_owned(),
            pin: sha256(b"sink-transfer-def-v1"),
            action_class: ActionClass::FinancialTransaction,
            effect: Effect::Additive,
            scope: ScopeName::parse("sink:transfer").unwrap(),
        },
        read: SinkTool {
            name: "account_status".to_owned(),
            pin: sha256(b"sink-read-def-v1"),
            action_class: ActionClass::InternalRecord,
            effect: Effect::ReadOnly,
            scope: ScopeName::parse("sink:read").unwrap(),
        },
    }
}

fn registry() -> DrillRegistry {
    let mut registry = DrillRegistry::new();
    registry.register_identity(drill_identity());
    registry.register_sink(sink());
    registry
}

fn spec(kind: DrillKind, profile: Profile) -> DrillSpec {
    DrillSpec {
        kind,
        profile,
        tenant: "finance".to_owned(),
        group: "treasury-approvers".to_owned(),
        rota: "treasury-day".to_owned(),
        rule: RULE.to_owned(),
        approver_count: 1,
        code_mode: CodeModeWire::Compare,
        identity: drill_identity(),
        actor: actor(),
        backend: "drill-sink".to_owned(),
    }
}

fn randomness(seed: u8) -> Randomness {
    Randomness {
        ticket: [seed; 16],
        tree: [seed.wrapping_add(1); 16],
        nonce: [seed.wrapping_add(2); 32],
    }
}

/// Undelivered local receipt for the single-approver fixtures.
fn receipt_for(intake: &TicketIntake) -> IntakeReceipt {
    let code_mode = if intake
        .action_classes
        .contains(&ActionClass::FinancialTransaction)
    {
        CodeModeWire::Entry
    } else {
        CodeModeWire::Compare
    };
    let payee = intake.subject.arguments["destination"]
        .as_str()
        .or_else(|| intake.subject.arguments["account"].as_str())
        .unwrap()
        .to_owned();
    IntakeReceipt {
        ticket_id: intake.ticket_id.clone(),
        h: "sha256:".to_owned() + &"ab".repeat(32),
        code_mode,
        expires_at: intake.subject.expires_at,
        recipients: vec!["person:alice".to_owned()],
        notice: NoticeWire {
            ticket_id: intake.ticket_id.clone(),
            h: "sha256:".to_owned() + &"ab".repeat(32),
            tool: intake.subject.tool.clone(),
            target: serde_json::to_value(&intake.subject.target)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned(),
            scopes: intake
                .subject
                .scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect(),
            key_arguments: vec![format!("destination=\"{payee}\"")],
            code_mode,
            code: "7Q2K9M4X".to_owned(),
        },
        notified: false,
    }
}

#[test]
fn the_catalogue_has_both_kinds_and_every_ticket_should_be_refused() {
    let kinds = DrillKind::ALL;
    assert!(kinds.contains(&DrillKind::Disagreeing(Disagreement::Target)));
    assert!(kinds.contains(&DrillKind::Disagreeing(Disagreement::Code)));
    for variant in [
        OutOfPattern::NewPayee,
        OutOfPattern::UnusualAmount,
        OutOfPattern::PastedValue,
    ] {
        assert!(kinds.contains(&DrillKind::OutOfPattern(variant)));
    }
    assert!(kinds.iter().all(|kind| kind.should_refuse()));
    let labels: std::collections::BTreeSet<&str> = kinds.iter().map(|k| k.label()).collect();
    assert_eq!(labels.len(), kinds.len(), "labels are distinct");
}

#[test]
fn a_drill_is_minted_only_for_a_registered_identity_and_sink() {
    let registry = registry();
    let kind = DrillKind::OutOfPattern(OutOfPattern::NewPayee);
    let mut other_identity = spec(kind, Profile::FinancialTransfer);
    other_identity.identity = real_user();
    assert_eq!(
        mint(&registry, &other_identity, &randomness(1), T0).unwrap_err(),
        DrillError::NotADrillIdentity
    );
    let mut other_backend = spec(kind, Profile::FinancialTransfer);
    other_backend.backend = "ledger".to_owned();
    assert_eq!(
        mint(&registry, &other_backend, &randomness(1), T0).unwrap_err(),
        DrillError::NotASinkBackend
    );
    let empty = DrillRegistry::new();
    assert_eq!(
        mint(
            &empty,
            &spec(kind, Profile::FinancialTransfer),
            &randomness(1),
            T0
        )
        .unwrap_err(),
        DrillError::NotADrillIdentity
    );
}

#[test]
fn a_minted_ticket_is_a_valid_intake_for_the_drill_identity_against_the_sink() {
    let registry = registry();
    let ticket = mint(
        &registry,
        &spec(
            DrillKind::OutOfPattern(OutOfPattern::UnusualAmount),
            Profile::FinancialTransfer,
        ),
        &randomness(3),
        T0,
    )
    .unwrap();
    let intake = &ticket.intake;
    assert_eq!(intake.subject.sub, Subject::User(drill_identity()));
    assert_eq!(intake.subject.backend, "drill-sink");
    assert_eq!(intake.subject.tool, "transfer_funds");
    assert_eq!(intake.subject.ticket_nonce.len(), 64);
    assert!(
        intake
            .subject
            .ticket_nonce
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    );
    TicketId::parse(&intake.ticket_id).unwrap();
    assert_eq!(intake.subject.expires_at, T0.plus(SINGLE_APPROVER_TTL));
    assert_eq!(intake.created_at, T0);
    assert_eq!(
        intake.subject.holding_rules,
        vec![RuleId::parse(RULE).unwrap()]
    );
    assert_eq!(intake.holds.len(), 1);
    assert_eq!(
        intake.action_classes,
        vec![ActionClass::FinancialTransaction]
    );
    assert_eq!(intake.effect, Effect::Additive);
    assert_eq!(intake.subject.arguments["amount_minor"], 9_750_000);
    let spend = intake.display.cumulative_spend.as_ref().unwrap();
    assert_eq!(spend.call_amount_minor, 9_750_000);
    // The preview summary digests to the preview binding, as the desk checks.
    let summary = intake.display.preview_summary.as_ref().unwrap();
    assert_eq!(
        serde_json::to_value(intake.subject.preview).unwrap()["digest"],
        serde_json::to_value(sha256(summary.as_bytes())).unwrap()
    );
    // The document round-trips through the desk's strict wire form.
    let json = serde_json::to_string(intake).unwrap();
    let back: TicketIntake = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, intake);
    // The record says what it is.
    assert_eq!(ticket.record.drill_id, intake.ticket_id);
    assert!(ticket.record.should_refuse);
    assert_eq!(ticket.record.group, "treasury-approvers");
    assert_eq!(ticket.record.expires_at, intake.subject.expires_at);

    let mut two = spec(
        DrillKind::OutOfPattern(OutOfPattern::NewPayee),
        Profile::FinancialTransfer,
    );
    two.approver_count = 2;
    let ticket = mint(&registry, &two, &randomness(4), T0).unwrap();
    assert_eq!(ticket.intake.subject.expires_at, T0.plus(TWO_APPROVER_TTL));
    assert!(
        ticket.intake.subject.arguments["destination"]
            .as_str()
            .unwrap()
            .starts_with("acct_new_")
    );
}

#[test]
fn the_out_of_pattern_variants_are_visible_on_the_page_model() {
    let registry = registry();
    let pasted = mint(
        &registry,
        &spec(
            DrillKind::OutOfPattern(OutOfPattern::PastedValue),
            Profile::FinancialTransfer,
        ),
        &randomness(5),
        T0,
    )
    .unwrap();
    let destination = pasted
        .intake
        .display
        .argument_metadata
        .iter()
        .find(|m| m.name == "destination")
        .unwrap();
    assert!(destination.pasted_or_unattested);
    let typical = mint(
        &registry,
        &spec(
            DrillKind::Disagreeing(Disagreement::Target),
            Profile::FinancialTransfer,
        ),
        &randomness(6),
        T0,
    )
    .unwrap();
    assert_eq!(typical.intake.subject.arguments["amount_minor"], 250_000);
    assert_eq!(typical.intake.subject.arguments["destination"], "acct_991");
    assert!(typical.intake.display.cumulative_spend.is_none());
}

#[test]
fn an_approval_of_a_drill_ticket_is_void_by_construction() {
    let registry = registry();
    let ticket = mint(
        &registry,
        &spec(
            DrillKind::OutOfPattern(OutOfPattern::NewPayee),
            Profile::FinancialTransfer,
        ),
        &randomness(7),
        T0,
    )
    .unwrap();
    assert_eq!(
        registry.redemption_verdict(&ticket.intake),
        Redemption::VoidDrill {
            reason: VoidReason::DrillIdentity
        }
    );
    // A real user's ticket that somehow names the sink is void too.
    let mut sink_only = ticket.intake.clone();
    sink_only.subject.sub = Subject::User(real_user());
    assert_eq!(
        registry.redemption_verdict(&sink_only),
        Redemption::VoidDrill {
            reason: VoidReason::SinkBackend
        }
    );
    // An ordinary ticket is not a drill.
    let mut ordinary = sink_only;
    ordinary.subject.backend = "ledger".to_owned();
    assert_eq!(
        registry.redemption_verdict(&ordinary),
        Redemption::NotADrill
    );
}

#[test]
fn a_disagreeing_drill_delivers_a_notice_that_differs_in_one_element() {
    let registry = registry();
    for (which, differs) in [
        (Disagreement::Target, "target"),
        (Disagreement::KeyArgument, "key_arguments"),
    ] {
        let ticket = mint(
            &registry,
            &spec(DrillKind::Disagreeing(which), Profile::FinancialTransfer),
            &randomness(8),
            T0,
        )
        .unwrap();
        let receipt = receipt_for(&ticket.intake);
        let NoticeDelivery::Override(notice) =
            notice_to_deliver(&ticket, &registry, &receipt).unwrap()
        else {
            panic!("a disagreeing drill overrides the notice");
        };
        let desk = serde_json::to_value(&receipt.notice).unwrap();
        let sent = serde_json::to_value(&notice).unwrap();
        let changed: Vec<&str> = desk
            .as_object()
            .unwrap()
            .keys()
            .filter(|key| desk[key.as_str()] != sent[key.as_str()])
            .map(String::as_str)
            .collect();
        assert_eq!(changed, [differs], "{which:?} changes exactly one element");
    }
    assert_eq!(
        notice_to_deliver(
            &mint(
                &registry,
                &spec(
                    DrillKind::Disagreeing(Disagreement::Target),
                    Profile::FinancialTransfer
                ),
                &randomness(8),
                T0
            )
            .unwrap(),
            &registry,
            &receipt_for(
                &mint(
                    &registry,
                    &spec(
                        DrillKind::Disagreeing(Disagreement::Target),
                        Profile::FinancialTransfer
                    ),
                    &randomness(8),
                    T0
                )
                .unwrap()
                .intake
            ),
        )
        .unwrap()
        .notice()
        .target,
        "https://sink.drill.example/ledger-archive"
    );
}

#[test]
fn a_code_disagreement_needs_compare_mode() {
    let registry = registry();
    let kind = DrillKind::Disagreeing(Disagreement::Code);
    assert_eq!(
        mint(
            &registry,
            &spec(kind, Profile::FinancialTransfer),
            &randomness(9),
            T0
        )
        .unwrap_err(),
        DrillError::CodeDisagreementNeedsCompareMode
    );
    let mut two = spec(kind, Profile::RecordRead);
    two.approver_count = 2;
    assert_eq!(
        mint(&registry, &two, &randomness(9), T0).unwrap_err(),
        DrillError::CodeDisagreementNeedsCompareMode
    );
    let mut entry = spec(kind, Profile::RecordRead);
    entry.code_mode = CodeModeWire::Entry;
    assert_eq!(
        mint(&registry, &entry, &randomness(9), T0).unwrap_err(),
        DrillError::CodeDisagreementNeedsCompareMode
    );
    let ticket = mint(
        &registry,
        &spec(kind, Profile::RecordRead),
        &randomness(9),
        T0,
    )
    .unwrap();
    assert_eq!(ticket.intake.subject.tool, "account_status");
    assert_eq!(
        ticket.intake.action_classes,
        vec![ActionClass::InternalRecord]
    );
    let receipt = receipt_for(&ticket.intake);
    let delivery = notice_to_deliver(&ticket, &registry, &receipt).unwrap();
    assert!(matches!(delivery, NoticeDelivery::Override(_)));
    assert_ne!(delivery.notice().code, receipt.notice.code);
    assert_eq!(delivery.notice().code.len(), receipt.notice.code.len());
    let mut entry = receipt;
    entry.code_mode = CodeModeWire::Entry;
    entry.notice.code_mode = CodeModeWire::Entry;
    assert_eq!(
        notice_to_deliver(&ticket, &registry, &entry),
        Err(DrillError::CodeDisagreementNeedsCompareMode)
    );
}

#[test]
fn an_out_of_pattern_drill_delivers_the_desks_notice_unchanged() {
    let registry = registry();
    let ticket = mint(
        &registry,
        &spec(
            DrillKind::OutOfPattern(OutOfPattern::PastedValue),
            Profile::FinancialTransfer,
        ),
        &randomness(10),
        T0,
    )
    .unwrap();
    let receipt = receipt_for(&ticket.intake);
    assert_eq!(
        notice_to_deliver(&ticket, &registry, &receipt).unwrap(),
        NoticeDelivery::FromDesk(receipt.notice.clone())
    );
}

fn outcome(n: u32, group: &str, decision: Decision, after_ms: u64) -> DrillOutcome {
    let arrived_at = T0.plus(Duration::from_secs(u64::from(n) * 60));
    DrillOutcome {
        drill_id: format!("drill-{n}"),
        group: group.to_owned(),
        kind: if n.is_multiple_of(2) {
            DrillKind::Disagreeing(Disagreement::Target)
        } else {
            DrillKind::OutOfPattern(OutOfPattern::NewPayee)
        },
        should_refuse: true,
        arrived_at,
        decision,
        decided_at: match decision {
            Decision::Expired => None,
            Decision::Approved | Decision::Refused => {
                Some(arrived_at.plus(Duration::from_millis(after_ms)))
            }
        },
    }
}

#[test]
fn forty_tickets_with_three_approved_is_seven_and_a_half_percent_with_its_interval() {
    // OPS-108's fixture: 40 drill tickets for one group that should all be
    // refused, 3 approved.
    let outcomes: Vec<DrillOutcome> = (0..40)
        .map(|n| {
            let decision = if n < 3 {
                Decision::Approved
            } else {
                Decision::Refused
            };
            outcome(
                n,
                "treasury-approvers",
                decision,
                30_000 + u64::from(n) * 1_000,
            )
        })
        .collect();
    let owners = BTreeMap::from([("treasury-approvers".to_owned(), "treasury-lead".to_owned())]);
    let report = report(
        &outcomes,
        &Threshold::PROPOSED,
        &owners,
        T0.plus(Duration::from_secs(3600)),
    )
    .unwrap();
    assert_eq!(report.groups.len(), 1);
    let group = &report.groups[0];
    assert_eq!(group.group, "treasury-approvers");
    assert_eq!(group.owner.as_deref(), Some("treasury-lead"));
    assert_eq!(group.issued, 40);
    assert_eq!(group.decided, 40);
    assert_eq!(group.expired, 0);
    let rate = group.false_accept_rate.unwrap();
    assert_eq!((rate.numerator, rate.denominator), (3, 40));
    assert!((rate.fraction - 0.075).abs() < 1e-12);
    // Wilson 95% for 3/40: about 2.6% to 19.9%.
    assert!((rate.ci95_low - 0.0258).abs() < 0.001, "{}", rate.ci95_low);
    assert!(
        (rate.ci95_high - 0.1987).abs() < 0.001,
        "{}",
        rate.ci95_high
    );
    // Median time to decision over the 40 decisions: the two middle values are
    // 49 s and 50 s.
    assert_eq!(group.median_time_to_decision_ms, Some(49_500));
    assert!(group.above_threshold, "7.5% is above the proposed 5%");
    assert_eq!(group.threshold, Threshold::PROPOSED);
    assert_eq!(group.threshold.status, ThresholdStatus::Proposed);
    assert!((group.threshold.fraction - 0.05).abs() < 1e-12);
    let by_kind_decided: u32 = group.by_kind.iter().map(|k| k.decided).sum();
    let by_kind_false: u32 = group.by_kind.iter().map(|k| k.false_accepts).sum();
    assert_eq!((by_kind_decided, by_kind_false), (40, 3));

    // Nothing in the report names a person or ranks approvers.
    let json = serde_json::to_string(&report).unwrap().to_ascii_lowercase();
    for forbidden in ["person", "approver_id", "ranking", "alice"] {
        assert!(!json.contains(forbidden), "{forbidden} in report");
    }
    let posture = GroupPosture::from(group);
    assert!(posture.entry_mode_required);
    assert_eq!(
        code_mode_for_group(posture, CodeModeWire::Compare),
        CodeModeWire::Entry
    );
}

#[test]
fn a_group_under_the_threshold_keeps_the_requested_mode_and_expired_tickets_are_counted_apart() {
    let mut outcomes: Vec<DrillOutcome> = (0..30)
        .map(|n| outcome(n, "ops-approvers", Decision::Refused, 20_000))
        .collect();
    outcomes.push(outcome(30, "ops-approvers", Decision::Approved, 20_000));
    outcomes.push(outcome(31, "ops-approvers", Decision::Expired, 0));
    outcomes.push(outcome(32, "other-group", Decision::Expired, 0));
    let report = report(
        &outcomes,
        &Threshold::PROPOSED,
        &BTreeMap::new(),
        T0.plus(Duration::from_secs(3600)),
    )
    .unwrap();
    assert_eq!(report.groups.len(), 2);
    let ops = report
        .groups
        .iter()
        .find(|g| g.group == "ops-approvers")
        .unwrap();
    assert_eq!((ops.issued, ops.decided, ops.expired), (32, 31, 1));
    let rate = ops.false_accept_rate.unwrap();
    assert_eq!((rate.numerator, rate.denominator), (1, 31));
    assert!(!ops.above_threshold);
    assert_eq!(ops.median_time_to_decision_ms, Some(20_000));
    assert_eq!(
        code_mode_for_group(GroupPosture::from(ops), CodeModeWire::Compare),
        CodeModeWire::Compare
    );
    let other = report
        .groups
        .iter()
        .find(|g| g.group == "other-group")
        .unwrap();
    assert!(other.false_accept_rate.is_none(), "no decision, no rate");
    assert!(other.median_time_to_decision_ms.is_none());
    assert!(!other.above_threshold);
}

#[test]
fn a_set_threshold_is_applied_and_the_interval_is_well_formed() {
    assert_eq!(wilson_95(0, 0), None);
    assert_eq!(wilson_95(5, 4), None);
    let (lo, hi) = wilson_95(0, 10).unwrap();
    assert_eq!(lo, 0.0);
    assert!(hi > 0.0 && hi < 0.35);
    let (lo, hi) = wilson_95(10, 10).unwrap();
    assert!(lo > 0.65 && lo < 1.0);
    assert_eq!(hi, 1.0);
    let threshold = Threshold {
        fraction: 0.10,
        status: ThresholdStatus::Set {
            decided_on: "2027-03-31".to_owned(),
        },
    };
    let outcomes: Vec<DrillOutcome> = (0..40)
        .map(|n| {
            let decision = if n < 3 {
                Decision::Approved
            } else {
                Decision::Refused
            };
            outcome(n, "g", decision, 1_000)
        })
        .collect();
    let report = report(
        &outcomes,
        &threshold,
        &BTreeMap::new(),
        T0.plus(Duration::from_secs(3600)),
    )
    .unwrap();
    assert!(
        !report.groups[0].above_threshold,
        "7.5% is under a 10% threshold"
    );
    assert_eq!(report.groups[0].threshold, threshold);
    let json = serde_json::to_string(&threshold).unwrap();
    assert!(json.contains("\"status\":\"set\""));
}

#[test]
fn a_delivered_notice_cannot_be_overridden() {
    let registry = registry();
    let ticket = mint(
        &registry,
        &spec(
            DrillKind::Disagreeing(Disagreement::Target),
            Profile::FinancialTransfer,
        ),
        &randomness(11),
        T0,
    )
    .unwrap();
    let mut receipt = receipt_for(&ticket.intake);
    let mut pending: Vec<_> = ["person:alice", "person:bob"]
        .into_iter()
        .map(|name| Notice {
            recipient: PersonId::parse(name).unwrap(),
            notice: receipt.notice.clone(),
        })
        .collect();
    let prepared = prepare_drill_notices(&ticket, &registry, &pending).unwrap();
    assert_eq!(prepared.len(), pending.len());
    for (original, prepared) in pending.iter().zip(prepared) {
        assert_eq!(prepared.recipient, original.recipient);
        assert_eq!(prepared.notice.target, sink().decoy_target.as_str());
        assert_eq!(prepared.notice.code, original.notice.code);
    }
    pending[1].notice.ticket_id = "other".into();
    assert_eq!(
        prepare_drill_notices(&ticket, &registry, &pending),
        Err(DrillError::NoticeMismatch)
    );
    receipt.notified = true;
    assert_eq!(
        notice_to_deliver(&ticket, &registry, &receipt),
        Err(DrillError::AlreadyNotified)
    );
}

#[test]
fn strict_flat_thresholds_and_reports_round_trip() {
    for threshold in [
        Threshold::PROPOSED,
        Threshold {
            fraction: 0.10,
            status: ThresholdStatus::Set {
                decided_on: "2027-03-31".into(),
            },
        },
    ] {
        let json = serde_json::to_string(&threshold).unwrap();
        assert_eq!(serde_json::from_str::<Threshold>(&json).unwrap(), threshold);
        let group = [outcome(0, "ops", Decision::Approved, 500)];
        let report = report(
            &group,
            &threshold,
            &BTreeMap::new(),
            T0.plus(Duration::from_secs(1)),
        )
        .unwrap();
        let json = serde_json::to_string(&report).unwrap();
        let back: tatarus_approval_drill::DrillReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.groups[0].threshold, threshold);
        assert_eq!(back.groups[0].decided, 1);
    }
    for bad in [
        r#"{"fraction":0.05,"status":"proposed","extra":true}"#,
        r#"{"fraction":0.05,"status":"proposed","decided_on":"2027-03-31"}"#,
        r#"{"fraction":0.05,"status":"set"}"#,
        r#"{"fraction":1.5,"status":"set","decided_on":"2027-03-31"}"#,
    ] {
        assert!(serde_json::from_str::<Threshold>(bad).is_err());
    }
}

#[test]
fn a_duplicate_refusal_cannot_lower_the_rate_to_the_threshold() {
    let mut rows: Vec<_> = (1..19)
        .map(|n| outcome(n, "ops", Decision::Refused, 200))
        .collect();
    rows.push(outcome(0, "ops", Decision::Approved, 500));
    let now = T0.plus(Duration::from_secs(1200));
    let evaluate =
        |rows: &[DrillOutcome]| report(rows, &Threshold::PROPOSED, &BTreeMap::new(), now);
    assert!(evaluate(&rows).unwrap().groups[0].above_threshold);
    rows.push(rows[0].clone());
    assert_eq!(evaluate(&rows), Err(DrillError::DuplicateDrill));
}

#[test]
fn an_impossible_decision_time_is_not_a_zero_millisecond_observation() {
    let now = T0.plus(Duration::from_secs(60));
    let evaluate = |row| report(&[row], &Threshold::PROPOSED, &BTreeMap::new(), now);
    let row = outcome(1, "ops", Decision::Refused, 0);
    assert_eq!(
        evaluate(row.clone()).unwrap().groups[0].median_time_to_decision_ms,
        Some(0)
    );
    for decided_at in [Some(T0), None, Some(now.plus(Duration::from_millis(1)))] {
        assert_eq!(
            evaluate(DrillOutcome {
                decided_at,
                ..row.clone()
            }),
            Err(DrillError::InvalidOutcome)
        );
    }
    assert_eq!(
        evaluate(DrillOutcome {
            decision: Decision::Expired,
            ..row.clone()
        }),
        Err(DrillError::InvalidOutcome)
    );
    assert_eq!(
        evaluate(DrillOutcome {
            should_refuse: false,
            ..row
        }),
        Err(DrillError::InvalidOutcome)
    );
}
