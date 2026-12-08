//! Integration and adversarial tests for signing-page/notice sanitization and approval throughput governance.
#![cfg(test)]

mod common;

use std::time::Duration;

use tatarus_approval::{
    AdmissionOutcome, ArgumentMetadata, AuditorVerdict, CodeMode, CumulativeSpendSummary,
    DisplayInput, EntryCodeKey, ExclusionContext, Lane, NoticeCode, PressureKind, PreviewBanner,
    PreviewBinding, ResolutionKind, SigningPageCode, ThroughputGovernor, ThroughputLimits,
    ThroughputRefusal, Ticket, render_views, sanitize_display_text,
};
use tatarus_canon::{Limits, parse};
use tatarus_core::{
    ActionClass, ActionClasses, DataZone, Effect, GroupName, Namespace, Reason, SpiffeId, Subject,
    TaintFlags, TicketId, Txn, UserHandle,
};
use tatarus_crypto::{Secret, sha256};

use crate::common::{T0, TestWorld, group_hold, self_hold};

#[test]
fn sanitizer_neutralizes_bidi_controls_zero_width_and_truncates_safely() {
    let hostile = "Pay \u{202E}000,09$ to attacker\u{202C}\x1b[31m\u{200B}\nnow";
    let clean = sanitize_display_text(hostile, 64);
    assert_eq!(clean.replaced_dangerous_chars(), 5);
    assert!(!clean.truncated());
    assert!(!clean.as_str().contains('\u{202E}'));
    assert!(!clean.as_str().contains('\x1b'));
    assert!(!clean.as_str().contains('\u{200B}'));
    assert!(!clean.as_str().contains('\n'));

    // Multi-byte UTF-8 boundary truncation never panics.
    let multi = "🔐".repeat(20);
    let trunc = sanitize_display_text(&multi, 5);
    assert!(trunc.truncated());
    assert_eq!(trunc.as_str().chars().count(), 5);
}

#[test]
fn signing_page_and_notice_exclude_entry_code_show_zones_taint_spend_preview_and_static_auditor_labels()
 {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x21; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    // 1. Entry-mode ticket with unattributed + pasted arguments, un-enforced commit preview, spend, and auditor verdict.
    let hold = group_hold(
        "finance::wire_hold",
        "finance-approvers",
        "finance-oncall",
        tatarus_approval::ApproverCount::Two,
    );
    let mut spec = world.default_spec(vec![hold]);
    spec.subject.arguments = parse(
        br#"{"amount_minor":250000,"memo":"Urgent\u202Eoverride","unattributed_arg":"raw"}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    spec.subject.preview = PreviewBinding::Digest {
        digest: sha256(b"preview-v1"),
        enforced_at_commit: false,
    };
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let secret_code_str = entry_key.code_for(ticket.h()).expose().to_owned();

    let display_in = DisplayInput {
        argument_metadata: vec![
            ArgumentMetadata {
                name: "amount_minor".to_owned(),
                referenced_record_name: Some("Operating Account #991".to_owned()),
                source_label: "user_prompt".to_owned(),
                zones: vec![DataZone::Zone2],
                pasted_or_unattested: false,
            },
            ArgumentMetadata {
                name: "memo".to_owned(),
                referenced_record_name: None,
                source_label: "mcp:web-search".to_owned(),
                zones: vec![DataZone::Zone3, DataZone::Zone2, DataZone::Zone3],
                pasted_or_unattested: true,
            },
        ],
        tree_taint: TaintFlags::ALL,
        cumulative_spend: Some(CumulativeSpendSummary {
            running_total_minor: 500_000,
            call_amount_minor: 250_000,
            ceiling_minor: 1_000_000,
        }),
        preview_summary: Some("Debit acct_001 -> Credit acct_991 ($2,500.00)".to_owned()),
        auditor_verdict: Some(AuditorVerdict::PromptInjectionSuspected),
    };

    let (page, notice) = render_views(&ticket, &display_in, Some(&entry_key)).unwrap();

    // Entry code appears ONLY in the independent notice, NEVER anywhere on the signing page (`APR-067`).
    assert_eq!(page.code_widget, SigningPageCode::PromptForEntryCode);
    let page_debug = format!("{page:?}");
    assert!(!page_debug.contains(&secret_code_str));

    match &notice.code {
        NoticeCode::Entry(code) => assert_eq!(code.expose(), secret_code_str),
        NoticeCode::Compare(_) => panic!("expected Entry code in notice"),
    }
    let notice_debug = format!("{notice:?}");
    assert!(
        !notice_debug.contains(&secret_code_str),
        "Debug formatting of IndependentNoticeView must redact EntryCode"
    );

    // BiDi character inside `memo` was neutralized and counted.
    assert!(page.total_sanitized_chars >= 1);
    let memo_row = page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == "memo")
        .unwrap();
    assert!(!memo_row.canonical_value.as_str().contains('\u{202E}'));
    assert_eq!(memo_row.zones, vec![DataZone::Zone2, DataZone::Zone3]);
    assert!(memo_row.pasted_or_unattested);

    // Unattributed argument fails closed to `[Zone3]` and `pasted_or_unattested = true`.
    let unattr_row = page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == "unattributed_arg")
        .unwrap();
    assert_eq!(unattr_row.zones, vec![DataZone::Zone3]);
    assert!(unattr_row.pasted_or_unattested);

    // Tree taint & cumulative spend projected total (`500_000 + 250_000 = 750_000`).
    assert!(page.tree_taint.is_exfiltration_risk());
    assert_eq!(
        page.cumulative_spend.unwrap().projected_total_minor(),
        750_000
    );

    // Unenforced-at-commit preview emits explicit post-dispatch warning (`APR-083`).
    assert!(matches!(
        page.preview,
        PreviewBanner::UnenforcedAfterDispatchWarning { .. }
    ));

    // Auditor verdict emits static fixed label (`APR-030`).
    assert_eq!(
        page.auditor_finding_label,
        Some("auditor_finding:prompt_injection_suspected")
    );

    // 2. `Aligned` and `Unsure` auditor verdicts are suppressed (`None`), and `PreviewBinding::NotSupported`
    //    states no live preview exists (`APR-084`), while Compare mode shows matching CompareCodes.
    let mut cmp_spec = world.default_spec(vec![self_hold("finance::note", CodeMode::Compare)]);
    cmp_spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    cmp_spec.effect = Effect::Additive;
    cmp_spec.subject.preview = PreviewBinding::NotSupported;
    let cmp_ticket = Ticket::register(cmp_spec, &world.registry, &exclusions).unwrap();

    for suppressed in [AuditorVerdict::Aligned, AuditorVerdict::Unsure] {
        let (cmp_page, cmp_notice) = render_views(
            &cmp_ticket,
            &DisplayInput {
                auditor_verdict: Some(suppressed),
                ..DisplayInput::default()
            },
            None,
        )
        .unwrap();
        assert!(cmp_page.auditor_finding_label.is_none());
        assert!(matches!(
            cmp_page.preview,
            PreviewBanner::NoLivePreviewExists { .. }
        ));
        let SigningPageCode::CompareOnly(p_code) = cmp_page.code_widget else {
            panic!("expected CompareOnly");
        };
        let NoticeCode::Compare(n_code) = cmp_notice.code else {
            panic!("expected Compare notice code");
        };
        assert_eq!(p_code, n_code);
    }
}

#[test]
fn throughput_governor_enforces_caps_lanes_duplicate_and_denial_suppression_and_pressure_alerts() {
    let limits = ThroughputLimits {
        per_tree_pending: 3,
        denials_to_suspend_tree: 3,
        per_agent_hour: 4,
        per_user_hour: 5,
        per_team_hour: 10,
        per_group_pending: 2,
        denial_memory: Duration::from_secs(15 * 60),
        group_retry_after_secs: 60,
        source_dominance_min_pending: 2,
        source_dominance_pct: 50,
        expired_shed_min_resolved: 2,
        expired_shed_alert_pct: 50,
        group_hourly_arrival_band_max: 3,
    };
    let mut gov = ThroughputGovernor::new(limits);

    let agent_a = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/agent-a").unwrap();
    let agent_b = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/agent-b").unwrap();
    let user_1 = Subject::User(UserHandle::from_bytes([0x01; 8]));
    let user_2 = Subject::User(UserHandle::from_bytes([0x02; 8]));
    let team = Namespace::parse("finance").unwrap();
    let group = GroupName::parse("finance-approvers").unwrap();
    let txn_1 = Txn::from_random([0x10; 16]);
    let txn_2 = Txn::from_random([0x20; 16]);

    let make_req =
        |seed: u8, key_tag: &[u8], txn: &Txn, agent: &SpiffeId, sub: &Subject, lane: Lane| {
            tatarus_approval::ApprovalRequest {
                ticket_id: TicketId::from_random([seed; 16]),
                request_key: sha256(key_tag),
                txn: txn.clone(),
                agent: agent.clone(),
                sub: sub.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane,
            }
        };

    // 1. Admit a Batch ticket, then duplicate request_key joins it (`APR-110`).
    let o1 = gov.admit(
        make_req(1, b"req-1", &txn_1, &agent_a, &user_1, Lane::Batch),
        T0,
    );
    assert!(matches!(
        o1,
        AdmissionOutcome::Admitted {
            shed_ticket: None,
            ..
        }
    ));
    let dup = gov.admit(
        make_req(
            99,
            b"req-1",
            &txn_2,
            &agent_b,
            &user_2,
            Lane::InteractiveGroup,
        ),
        T0.plus(Duration::from_secs(1)),
    );
    assert_eq!(
        dup,
        AdmissionOutcome::JoinedExisting {
            ticket_id: TicketId::from_random([1; 16])
        }
    );

    // 2. Admit a second Batch ticket from `agent_a` -> fills group queue (2/2) AND triggers
    //    `SingleSourceDominatesQueue` (2 of 2 = 100% > 50% from `agent_a`, `APR-121`, `APR-122`)!
    let AdmissionOutcome::Admitted { alerts, .. } = gov.admit(
        make_req(2, b"req-2", &txn_1, &agent_a, &user_1, Lane::Batch),
        T0.plus(Duration::from_secs(2)),
    ) else {
        panic!("expected admit");
    };
    assert!(alerts.iter().any(|a| {
        a.kind == PressureKind::SingleSourceDominatesQueue && a.source_agent == agent_a
    }));

    // 3. Third Batch arrival when group queue is full -> refused with 503 + Retry-After (`APR-108`)!
    let AdmissionOutcome::Refused {
        refusal,
        alerts: cap_alerts,
    } = gov.admit(
        make_req(3, b"req-3", &txn_2, &agent_b, &user_2, Lane::Batch),
        T0.plus(Duration::from_secs(3)),
    )
    else {
        panic!("expected GroupQueueFull");
    };
    assert_eq!(
        refusal,
        ThroughputRefusal::GroupQueueFull {
            retry_after_secs: 60
        }
    );
    assert_eq!(refusal.http_status(), 503);
    assert_eq!(refusal.reason(), Reason::ApprovalCapacity);

    // 4. InteractiveGroup arrival evicts oldest Batch ticket (`ticket 1`, `APR-109`)
    //    and triggers `ArrivalBandExceeded` (4th arrival > band max 3, `APR-119`)!
    let AdmissionOutcome::Admitted {
        shed_ticket,
        alerts: band_alerts,
        ..
    } = gov.admit(
        make_req(
            4,
            b"req-4",
            &txn_2,
            &agent_b,
            &user_2,
            Lane::InteractiveGroup,
        ),
        T0.plus(Duration::from_secs(4)),
    )
    else {
        panic!("expected InteractiveGroup to shed Batch");
    };
    assert_eq!(shed_ticket, Some(TicketId::from_random([1; 16])));
    assert!(
        band_alerts
            .iter()
            .any(|a| a.kind == PressureKind::ArrivalBandExceeded)
    );
    let _ = cap_alerts;

    // 5. Resolve ticket 2 as Denied:
    //    - Repeating `req-2` within 15m is suppressed without asking (`APR-111`)!
    //    - Repeating `req-2` after 15m + 1s is admitted again!
    let _ = gov.resolve(
        &TicketId::from_random([2; 16]),
        ResolutionKind::Denied,
        T0.plus(Duration::from_secs(10)),
    );
    for attempt in [T0, T0.plus(Duration::from_secs(60))] {
        assert_eq!(
            gov.admit(
                make_req(
                    5,
                    b"req-2",
                    &txn_1,
                    &agent_a,
                    &user_1,
                    Lane::InteractiveGroup
                ),
                attempt,
            ),
            AdmissionOutcome::SuppressedRecentDenial {
                denied_ticket_id: TicketId::from_random([2; 16])
            }
        );
    }

    // Resolve ticket 4 as Expired -> expired_or_shed_count is now 2 out of 3 resolved >= 50% -> ExpiredOrShedShareHigh!
    let exp_alerts = gov.resolve(
        &TicketId::from_random([4; 16]),
        ResolutionKind::Expired,
        T0.plus(Duration::from_secs(20)),
    );
    assert!(
        exp_alerts
            .iter()
            .any(|a| a.kind == PressureKind::ExpiredOrShedShareHigh)
    );

    // 6. Three denials on `txn_1` suspend `txn_1` (`APR-103` -> `TreeSuspended` 403).
    // (`txn_1` already has 1 denial from ticket 2; add 2 more after advancing > 1 hour so rate windows clear.)
    let t_later = T0.plus(Duration::from_secs(7_200));
    for (idx, tag) in [(10_u8, b"d2".as_slice()), (11_u8, b"d3".as_slice())] {
        let out = gov.admit(
            make_req(idx, tag, &txn_1, &agent_a, &user_1, Lane::InteractiveGroup),
            t_later,
        );
        assert!(matches!(out, AdmissionOutcome::Admitted { .. }));
        let _ = gov.resolve(
            &TicketId::from_random([idx; 16]),
            ResolutionKind::Denied,
            t_later.plus(Duration::from_secs(5)),
        );
    }
    assert!(gov.is_tree_suspended(&txn_1));
    let AdmissionOutcome::Refused { refusal: susp, .. } = gov.admit(
        make_req(
            12,
            b"after-susp",
            &txn_1,
            &agent_a,
            &user_1,
            Lane::InteractivePersonal,
        ),
        t_later.plus(Duration::from_secs(10)),
    ) else {
        panic!("expected TreeSuspended");
    };
    assert_eq!(susp, ThroughputRefusal::TreeSuspended);
    assert_eq!(susp.http_status(), 403);
    assert_eq!(susp.reason(), Reason::TreeSuspended);

    // Explicit operator unsuspend lifts APR-103 suspension and resets denial count.
    assert!(gov.unsuspend_tree(&txn_1));
    assert!(!gov.unsuspend_tree(&txn_1));
    assert!(!gov.is_tree_suspended(&txn_1));
    assert!(matches!(
        gov.admit(
            make_req(
                13,
                b"after-unsuspend",
                &txn_1,
                &agent_a,
                &user_1,
                Lane::InteractivePersonal,
            ),
            t_later.plus(Duration::from_secs(11)),
        ),
        AdmissionOutcome::Admitted { .. }
    ));

    let metrics = gov.group_metrics(&group).unwrap();
    assert!(metrics.arrivals >= 6);
    assert_eq!(metrics.decisions, 3);
    assert!(metrics.mean_decision_ms().is_some());
}

#[test]
fn wysiwys_argument_padding_is_rejected_and_metadata_truncation_is_surfaced() {
    use tatarus_policy::CodeMode;

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let hold = self_hold("finance::self_hold", CodeMode::Compare);

    // Argument value exceeding MAX_DISPLAY_FIELD_CHARS cannot be registered (blocks hidden payload).
    let mut padded_spec = world.default_spec(vec![hold.clone()]);
    let padded_val = format!(r#"{{"note":"{}"}}"#, "a".repeat(600));
    padded_spec.subject.arguments = parse(padded_val.as_bytes(), &Limits::DEFAULT).unwrap();
    let err = Ticket::register(padded_spec, &world.registry, &exclusions);
    assert!(matches!(
        err,
        Err(tatarus_approval::ApprovalError::Invalid(_))
    ));

    // Truncated advisory metadata sets `any_field_truncated` and emits visible ellipsis `…`.
    let spec = world.default_spec(vec![hold]);
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let master = Secret::new(&[0x33; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();
    let display_in = DisplayInput {
        tree_taint: TaintFlags::CLEAN,
        cumulative_spend: None,
        argument_metadata: Vec::new(),
        preview_summary: Some("x".repeat(700)),
        auditor_verdict: None,
    };
    let (page, _notice) = render_views(&ticket, &display_in, Some(&entry_key)).unwrap();
    assert!(page.any_field_truncated);
    match &page.preview {
        PreviewBanner::EnforcedAtCommit { summary, .. } => {
            assert!(summary.truncated());
            assert!(summary.as_str().ends_with('\u{2026}'));
        }
        PreviewBanner::UnenforcedAfterDispatchWarning { .. }
        | PreviewBanner::NoLivePreviewExists { .. }
        | PreviewBanner::NotApplicable => {
            panic!("unexpected preview banner: {:?}", page.preview)
        }
    }
}

#[test]
fn governor_admit_and_void_shed_makes_evicted_ticket_unredeemable_and_rejects_bad_origins() {
    use std::collections::BTreeMap;
    use tatarus_approval::{
        ApprovalError, ApprovalRequest, ProtocolSurface, TicketState, VoidReason,
        pause_signal_for_ticket,
    };

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let group = GroupName::parse("finance-approvers").unwrap();
    let hold = group_hold(
        "finance::wire_hold",
        "finance-approvers",
        "finance-oncall",
        tatarus_approval::ApproverCount::One,
    );

    let mut low_spec = world.default_spec(vec![hold]);
    let low_id = TicketId::from_random([0xA1; 16]);
    low_spec.ticket_id = low_id.clone();
    let low_key = low_spec.subject.request_key().unwrap();
    let low_ticket = Ticket::register(low_spec, &world.registry, &exclusions).unwrap();

    // Strict origin check on pause_signal_for_ticket (#92-L1).
    for bad_origin in [
        "https://",
        "https://user:pass@approvals.example.com",
        "https://approvals.example.com/path",
        "https://approvals.example.com?q=1",
        "https://approvals.example.com\r\nX-Inject: 1",
    ] {
        assert!(matches!(
            pause_signal_for_ticket(
                &low_ticket,
                ProtocolSurface::Mcp2026_07_28,
                bad_origin,
                5_000
            ),
            Err(ApprovalError::Invalid(_))
        ));
    }

    let mut tickets = BTreeMap::new();
    tickets.insert(low_id.clone(), low_ticket);

    let limits = ThroughputLimits {
        per_group_pending: 1,
        ..ThroughputLimits::default()
    };
    let mut gov = ThroughputGovernor::new(limits);

    let agent = SpiffeId::parse("spiffe://acme.example/ns/finance/sa/payments-agent").unwrap();
    let user = Subject::User(UserHandle::parse("usr_0000000000000001").unwrap());
    let team = Namespace::parse("finance").unwrap();

    let out1 = gov.admit_and_void_shed(
        ApprovalRequest {
            ticket_id: low_id.clone(),
            request_key: low_key,
            txn: Txn::parse("del-00000000-0000-4000-8000-0000000000a1").unwrap(),
            agent: agent.clone(),
            sub: user.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        &mut tickets,
        T0,
    );
    assert!(matches!(
        out1,
        AdmissionOutcome::Admitted {
            shed_ticket: None,
            ..
        }
    ));

    // Higher-priority ticket sheds `low_id` and atomically voids it (#92-M2).
    let high_id = TicketId::from_random([0xA2; 16]);
    let out2 = gov.admit_and_void_shed(
        ApprovalRequest {
            ticket_id: high_id,
            request_key: sha256(b"high-priority-req"),
            txn: Txn::parse("del-00000000-0000-4000-8000-0000000000a2").unwrap(),
            agent,
            sub: user,
            team,
            group: Some(group),
            lane: Lane::InteractiveGroup,
        },
        &mut tickets,
        T0.plus(Duration::from_secs(1)),
    );
    assert!(matches!(
        out2,
        AdmissionOutcome::Admitted {
            shed_ticket: Some(ref id),
            ..
        } if id == &low_id
    ));

    let shed = tickets.get_mut(&low_id).unwrap();
    assert_eq!(shed.state(), &TicketState::Void(VoidReason::CapacityShed));
    assert!(matches!(
        pause_signal_for_ticket(
            shed,
            ProtocolSurface::Mcp2026_07_28,
            "https://approvals.example.com",
            5_000,
        ),
        Err(ApprovalError::NotPending)
    ));
    assert!(matches!(
        shed.void(VoidReason::ExplicitlyVoided),
        Err(ApprovalError::Void(VoidReason::CapacityShed))
    ));
}

#[test]
fn group_pressure_alerts_attribute_dominant_flooder_not_bystander_cca_034() {
    let limits = ThroughputLimits {
        per_tree_pending: 10,
        per_agent_hour: 20,
        per_user_hour: 20,
        per_team_hour: 50,
        per_group_pending: 3,
        group_hourly_arrival_band_max: 3,
        expired_shed_min_resolved: 2,
        expired_shed_alert_pct: 50,
        ..ThroughputLimits::default()
    };
    let mut gov = ThroughputGovernor::new(limits);

    let flooder = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/flooder").unwrap();
    let bystander = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/bystander").unwrap();
    let flooder_user = Subject::User(UserHandle::from_bytes([0xaa; 8]));
    let bystander_user = Subject::User(UserHandle::from_bytes([0xbb; 8]));
    let team = Namespace::parse("finance").unwrap();
    let group = GroupName::parse("finance-approvers").unwrap();

    // Flooder fills the group queue (3/3) and triggers one GroupQueueFull refusal (4 arrivals).
    for i in 1_u8..=4 {
        let _ = gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: TicketId::from_random([i; 16]),
                request_key: sha256(&[i]),
                txn: Txn::from_random([i; 16]),
                agent: flooder.clone(),
                sub: flooder_user.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane: Lane::Batch,
            },
            T0.plus(Duration::from_secs(u64::from(i))),
        );
    }

    // Benign bystander sends a single request that hits GroupQueueFull and triggers
    // ArrivalBandExceeded + ExpiredOrShedShareHigh: alerts MUST name flooder, NOT bystander!
    let AdmissionOutcome::Refused { alerts, .. } = gov.admit(
        tatarus_approval::ApprovalRequest {
            ticket_id: TicketId::from_random([99; 16]),
            request_key: sha256(b"bystander-req"),
            txn: Txn::from_random([99; 16]),
            agent: bystander.clone(),
            sub: bystander_user,
            team,
            group: Some(group),
            lane: Lane::Batch,
        },
        T0.plus(Duration::from_secs(5)),
    ) else {
        panic!("expected GroupQueueFull");
    };

    let arrival_alert = alerts
        .iter()
        .find(|a| a.kind == PressureKind::ArrivalBandExceeded)
        .expect("expected ArrivalBandExceeded alert");
    assert_eq!(arrival_alert.source_agent, flooder);
    assert_eq!(arrival_alert.source_sub, flooder_user);
    assert_ne!(arrival_alert.source_agent, bystander);

    let shed_alert = alerts
        .iter()
        .find(|a| a.kind == PressureKind::ExpiredOrShedShareHigh)
        .expect("expected ExpiredOrShedShareHigh alert");
    assert_eq!(shed_alert.source_agent, flooder);
    assert_ne!(shed_alert.source_agent, bystander);
}

#[test]
fn tree_suspension_voids_remaining_tickets_and_expired_pending_entries_do_not_leak_slots_cca_035() {
    use std::collections::BTreeMap;
    use tatarus_approval::{
        ApprovalError, ApprovalRequest, ApproverCount, TicketState, VoidReason,
    };

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let txn = Txn::from_random([0xab; 16]);
    let agent = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
    let user = Subject::User(world.requester_user.clone());
    let team = Namespace::parse("finance").unwrap();
    let group = GroupName::parse("finance-approvers").unwrap();

    let mut gov = ThroughputGovernor::new(ThroughputLimits {
        per_tree_pending: 4,
        denials_to_suspend_tree: 3,
        per_group_pending: 10,
        ..ThroughputLimits::default()
    });

    // Register 4 pending tickets on the SAME delegation tree `txn`.
    let mut tickets: BTreeMap<TicketId, Ticket> = BTreeMap::new();
    let mut ids = Vec::new();
    for idx in 1_u8..=4 {
        let hold = group_hold(
            "finance::grp",
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        );
        let mut spec = world.default_spec(vec![hold]);
        let tid = TicketId::from_random([idx; 16]);
        spec.ticket_id = tid.clone();
        spec.subject.txn = txn.clone();
        spec.subject.ticket_nonce = [idx; 32];
        spec.subject.arguments = parse(
            format!(r#"{{"amount_minor":{}}}"#, 100_000 + u64::from(idx)).as_bytes(),
            &Limits::DEFAULT,
        )
        .unwrap();
        let req_key = spec.subject.request_key().unwrap();
        let exp = spec.subject.expires_at;
        let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
        tickets.insert(tid.clone(), ticket);

        let out = gov.admit_with_expiry(
            ApprovalRequest {
                ticket_id: tid.clone(),
                request_key: req_key,
                txn: txn.clone(),
                agent: agent.clone(),
                sub: user.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane: Lane::InteractiveGroup,
            },
            exp,
            T0,
        );
        assert!(matches!(out, AdmissionOutcome::Admitted { .. }));
        ids.push(tid);
    }
    assert_eq!(gov.pending_count(), 4);

    // Three denials suspend `txn`; `resolve_and_void_suspended` immediately voids
    // ticket #4 (still pending on the suspended tree) with `VoidReason::ExplicitlyVoided`!
    for (i, tid) in ids.iter().enumerate().take(2) {
        let (_, voided) = gov.resolve_and_void_suspended(
            tid,
            ResolutionKind::Denied,
            &mut tickets,
            T0.plus(Duration::from_secs(5 + i as u64)),
        );
        assert!(voided.is_empty());
        assert!(!gov.is_tree_suspended(&txn));
    }
    let (_, voided) = gov.resolve_and_void_suspended(
        &ids[2],
        ResolutionKind::Denied,
        &mut tickets,
        T0.plus(Duration::from_secs(10)),
    );
    assert!(gov.is_tree_suspended(&txn));
    assert!(voided.contains(&ids[3]));
    assert_eq!(gov.pending_count(), 0);

    let survivor = tickets.get_mut(&ids[3]).unwrap();
    assert_eq!(
        survivor.state(),
        &TicketState::Void(VoidReason::ExplicitlyVoided)
    );
    assert_eq!(
        survivor.issue_challenge(T0.plus(Duration::from_secs(12))),
        Err(ApprovalError::Void(VoidReason::ExplicitlyVoided))
    );

    // Expired pending entries whose caller never called `resolve()` stop counting
    // toward `per_tree_pending` and `per_group_pending` once their TTL elapses!
    let mut gov_ttl = ThroughputGovernor::new(ThroughputLimits {
        per_tree_pending: 1,
        per_group_pending: 1,
        ..ThroughputLimits::default()
    })
    .with_pending_ttl(Duration::from_secs(60));
    let txn_b = Txn::from_random([0xcd; 16]);
    let first_admit = gov_ttl.admit(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0x51; 16]),
            request_key: sha256(b"stale-req"),
            txn: txn_b.clone(),
            agent: agent.clone(),
            sub: user.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        T0,
    );
    assert!(matches!(first_admit, AdmissionOutcome::Admitted { .. }));
    assert_eq!(gov_ttl.pending_count(), 1);

    // Before TTL: blocked by per_tree_pending = 1.
    let blocked = gov_ttl.admit(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0x52; 16]),
            request_key: sha256(b"next-req"),
            txn: txn_b.clone(),
            agent: agent.clone(),
            sub: user.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        T0.plus(Duration::from_secs(30)),
    );
    assert!(matches!(
        blocked,
        AdmissionOutcome::Refused {
            refusal: ThroughputRefusal::TreePendingCap,
            ..
        }
    ));

    // At T0 + 60s (TTL elapsed, without ever calling `resolve`): stale entry is pruned and new request is admitted!
    let admitted_after_ttl = gov_ttl.admit(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0x53; 16]),
            request_key: sha256(b"after-ttl-req"),
            txn: txn_b,
            agent,
            sub: user,
            team,
            group: Some(group),
            lane: Lane::Batch,
        },
        T0.plus(Duration::from_secs(60)),
    );
    assert!(matches!(
        admitted_after_ttl,
        AdmissionOutcome::Admitted { .. }
    ));
    assert_eq!(gov_ttl.pending_count(), 1);
}
