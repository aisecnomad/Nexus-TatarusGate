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
// Not re-exported at the crate root: `lib.rs` is unchanged by EM-03a.
use tatarus_approval::display::{DisplayRefusal, ensure_displayable};
use tatarus_canon::{Limits, parse};
use tatarus_core::{
    ActionClass, ActionClasses, DataZone, Effect, GroupName, Namespace, Reason, SpiffeId, Subject,
    TaintFlags, TicketId, Txn, UserHandle,
};
use tatarus_crypto::{Secret, sha256};

use crate::common::{T0, TestWorld, display_witness, group_hold, self_hold, witnessed_key};

#[test]
fn sanitizer_neutralizes_bidi_controls_zero_width_and_truncates_safely() {
    // EM-03a (ledger T-020): the sanitizer no longer replaces a dangerous character with
    // U+FFFD and no longer truncates. Each such character is written as its escape, so it
    // is visible and the text reads back exactly, and a text over the bound is refused
    // whole. The test keeps its name because the traceability evidence cites it.
    let hostile = "Pay \u{202E}000,09$ to attacker\u{202C}\x1b[31m\u{200B}\nnow";
    let clean = sanitize_display_text(hostile, 64).unwrap();
    assert_eq!(clean.replaced_dangerous_chars(), 5);
    assert!(!clean.truncated());
    assert!(!clean.as_str().contains('\u{202E}'));
    assert!(!clean.as_str().contains('\x1b'));
    assert!(!clean.as_str().contains('\u{200B}'));
    assert!(!clean.as_str().contains('\n'));
    assert!(!clean.as_str().contains('\u{FFFD}'));
    assert_eq!(
        clean.as_str(),
        "Pay \\u202e000,09$ to attacker\\u202c\\u001b[31m\\u200b\\nnow"
    );

    // One character over the bound is a refusal, not a shorter text. EM-03a review (H2):
    // a character outside printable ASCII is now written as its escape, so each of these
    // twenty emoji is a twelve-character surrogate pair, and an escape is never split.
    let multi = "🔐".repeat(20);
    let written = "\\ud83d\\udd10".repeat(20);
    assert_eq!(written.chars().count(), 240);
    assert_eq!(
        sanitize_display_text(&multi, 240).unwrap().as_str(),
        written
    );
    assert_eq!(
        sanitize_display_text(&multi, 239),
        Err(DisplayRefusal::FieldTooLong)
    );
    assert_eq!(
        sanitize_display_text(&multi, 5),
        Err(DisplayRefusal::FieldTooLong)
    );
    // The bound counts the text as written: an escaped character costs its escape.
    assert_eq!(
        sanitize_display_text("\u{200B}", 6).unwrap().as_str(),
        "\\u200b"
    );
    assert_eq!(
        sanitize_display_text("\u{200B}", 5),
        Err(DisplayRefusal::FieldTooLong)
    );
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
        digest: sha256(b"Debit acct_001 -> Credit acct_991 ($2,500.00)"),
        enforced_at_commit: false,
    };

    // EM-03a review (M4): the annotations are fixed at registration and stored on the
    // ticket, so they are set on the spec before it registers instead of being passed to
    // `render_views`.
    spec.display = DisplayInput {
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
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let secret_code_str = entry_key.code_for(ticket.h()).expose().to_owned();

    let (page, notice) = render_views(&ticket, Some(&entry_key)).unwrap();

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

    // BiDi character inside `memo` was neutralized and counted. (EM-03a review, L3: a
    // name is shown as a JSON string, quotation marks included.)
    assert!(page.total_sanitized_chars >= 1);
    let memo_row = page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == r#""memo""#)
        .unwrap();
    assert!(!memo_row.canonical_value.as_str().contains('\u{202E}'));
    assert_eq!(memo_row.zones, vec![DataZone::Zone2, DataZone::Zone3]);
    assert!(memo_row.pasted_or_unattested);

    // Unattributed argument fails closed to `[Zone3]` and `pasted_or_unattested = true`.
    let unattr_row = page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == r#""unattributed_arg""#)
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

    // EM-03a review (M4): the verdict is part of the annotations fixed at registration, so
    // each verdict is its own ticket.
    for suppressed in [AuditorVerdict::Aligned, AuditorVerdict::Unsure] {
        let mut verdict_spec = cmp_spec.clone();
        verdict_spec.display = DisplayInput {
            auditor_verdict: Some(suppressed),
            ..DisplayInput::default()
        };
        let cmp_ticket = Ticket::register(verdict_spec, &world.registry, &exclusions).unwrap();
        let (cmp_page, cmp_notice) = render_views(&cmp_ticket, None).unwrap();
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
                request_key: witnessed_key(key_tag),
                txn: txn.clone(),
                agent: agent.clone(),
                sub: sub.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane,
            }
        };

    // 1. Admit a Batch ticket, then duplicate request_key in the same `txn` joins it (`APR-110`).
    let o1 = gov.admit(
        make_req(1, b"req-1", &txn_1, &agent_a, &user_1, Lane::Batch),
        &display_witness(b"req-1"),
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
            &txn_1,
            &agent_b,
            &user_2,
            Lane::InteractiveGroup,
        ),
        &display_witness(b"req-1"),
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
        &display_witness(b"req-2"),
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
        &display_witness(b"req-3"),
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
        &display_witness(b"req-4"),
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
                &display_witness(b"req-2"),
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
            &display_witness(tag),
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
        &display_witness(b"after-susp"),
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
            &display_witness(b"after-unsuspend"),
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
fn wysiwys_argument_padding_is_rejected_and_long_values_are_shown_whole_or_refused() {
    use tatarus_approval::MAX_DISPLAY_FIELD_CHARS;
    use tatarus_policy::CodeMode;

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let hold = self_hold("finance::self_hold", CodeMode::Compare);

    // Exceeding MAX_DISPLAY_ARGUMENTS (64) cannot be registered (blocks hidden padding).
    let mut padded_spec = world.default_spec(vec![hold.clone()]);
    let many_args: String = (0..65)
        .map(|i| format!(r#""k{i}":{i}"#))
        .collect::<Vec<_>>()
        .join(",");
    let padded_val = format!("{{{many_args}}}");
    padded_spec.subject.arguments = parse(padded_val.as_bytes(), &Limits::DEFAULT).unwrap();
    let err = Ticket::register(padded_spec, &world.registry, &exclusions);
    assert!(matches!(
        err,
        Err(tatarus_approval::ApprovalError::Invalid(_))
    ));

    // EM-03a (ledger T-020). This test was named `..._metadata_truncation_is_surfaced`
    // and asserted that a 600-character value and a 700-character preview summary were
    // cut at 512 characters, ended in `…` and were counted in `total_truncated_fields`.
    // That was the defect: the approver signed `H` over the whole value and was shown
    // part of it. A long value and a long summary are now shown whole, and nothing is
    // counted as truncated because nothing can be.
    let mut spec = world.default_spec(vec![hold.clone()]);
    let long_arg = format!(r#"{{"note":"{}"}}"#, "a".repeat(600));
    spec.subject.arguments = parse(long_arg.as_bytes(), &Limits::DEFAULT).unwrap();
    let long_preview = "x".repeat(700);
    spec.subject.preview = PreviewBinding::Digest {
        digest: sha256(long_preview.as_bytes()),
        enforced_at_commit: true,
    };
    // EM-03a review (M4): the annotations are fixed on the spec at registration.
    spec.display = DisplayInput {
        tree_taint: TaintFlags::CLEAN,
        cumulative_spend: None,
        argument_metadata: Vec::new(),
        preview_summary: Some(long_preview),
        auditor_verdict: None,
    };
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let master = Secret::new(&[0x33; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();
    let (page, notice) = render_views(&ticket, Some(&entry_key)).unwrap();
    assert_eq!(page.total_truncated_fields, 0);
    assert_eq!(notice.total_truncated_fields, 0);
    assert!(!page.arguments[0].canonical_value.truncated());
    assert_eq!(
        page.arguments[0].canonical_value.as_str(),
        format!("\"{}\"", "a".repeat(600))
    );
    // EM-03a review (L3): a notice line is the member `"name":value`.
    assert_eq!(
        notice.key_arguments[0].as_str(),
        format!("\"note\":\"{}\"", "a".repeat(600))
    );
    match &page.preview {
        PreviewBanner::EnforcedAtCommit { summary, .. } => {
            assert!(!summary.truncated());
            assert_eq!(summary.as_str(), "x".repeat(700));
        }
        PreviewBanner::UnenforcedAfterDispatchWarning { .. }
        | PreviewBanner::NoLivePreviewExists { .. }
        | PreviewBanner::NotApplicable => {
            panic!("unexpected preview banner: {:?}", page.preview)
        }
    }

    // A value too long for the page is refused like the padding above: it cannot be
    // registered, so there is never a page that would have to cut it.
    let mut oversized = world.default_spec(vec![hold]);
    let too_long = format!(r#"{{"note":"{}"}}"#, "a".repeat(MAX_DISPLAY_FIELD_CHARS));
    oversized.subject.arguments = parse(too_long.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        Ticket::register(oversized, &world.registry, &exclusions),
        Err(tatarus_approval::ApprovalError::Invalid(
            DisplayRefusal::FieldTooLong.message()
        ))
    );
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
    let low_shown = ensure_displayable(&low_spec.subject, &low_spec.display).unwrap();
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
        &low_shown,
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
            request_key: witnessed_key(b"high-priority-req"),
            txn: Txn::parse("del-00000000-0000-4000-8000-0000000000a2").unwrap(),
            agent,
            sub: user,
            team,
            group: Some(group),
            lane: Lane::InteractiveGroup,
        },
        &display_witness(b"high-priority-req"),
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
    assert_eq!(
        shed.state(),
        &TicketState::Void(VoidReason::ExplicitlyVoided)
    );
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
        shed.void(),
        Err(ApprovalError::Void(VoidReason::ExplicitlyVoided))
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
                request_key: witnessed_key(&[i]),
                txn: Txn::from_random([i; 16]),
                agent: flooder.clone(),
                sub: flooder_user.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane: Lane::Batch,
            },
            &display_witness(&[i]),
            T0.plus(Duration::from_secs(u64::from(i))),
        );
    }

    // Benign bystander sends a single request that hits GroupQueueFull and triggers
    // ArrivalBandExceeded + ExpiredOrShedShareHigh: alerts MUST name flooder, NOT bystander!
    let AdmissionOutcome::Refused { alerts, .. } = gov.admit(
        tatarus_approval::ApprovalRequest {
            ticket_id: TicketId::from_random([99; 16]),
            request_key: witnessed_key(b"bystander-req"),
            txn: Txn::from_random([99; 16]),
            agent: bystander.clone(),
            sub: bystander_user,
            team,
            group: Some(group),
            lane: Lane::Batch,
        },
        &display_witness(b"bystander-req"),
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
        let req_shown = ensure_displayable(&spec.subject, &spec.display).unwrap();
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
            &req_shown,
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
        survivor.issue_challenge(
            &tatarus_core::RuleId::parse("finance::grp").unwrap(),
            T0.plus(Duration::from_secs(12))
        ),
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
            request_key: witnessed_key(b"stale-req"),
            txn: txn_b.clone(),
            agent: agent.clone(),
            sub: user.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        &display_witness(b"stale-req"),
        T0,
    );
    assert!(matches!(first_admit, AdmissionOutcome::Admitted { .. }));
    assert_eq!(gov_ttl.pending_count(), 1);

    // Before TTL: blocked by per_tree_pending = 1.
    let blocked = gov_ttl.admit(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0x52; 16]),
            request_key: witnessed_key(b"next-req"),
            txn: txn_b.clone(),
            agent: agent.clone(),
            sub: user.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        &display_witness(b"next-req"),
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
            request_key: witnessed_key(b"after-ttl-req"),
            txn: txn_b,
            agent,
            sub: user,
            team,
            group: Some(group),
            lane: Lane::Batch,
        },
        &display_witness(b"after-ttl-req"),
        T0.plus(Duration::from_secs(60)),
    );
    assert!(matches!(
        admitted_after_ttl,
        AdmissionOutcome::Admitted { .. }
    ));
    assert_eq!(gov_ttl.pending_count(), 1);
}

#[test]
fn sanitizer_neutralizes_unicode_tags_variation_selectors_and_invisible_fillers() {
    let stealth = concat!(
        "acct_991",
        "\u{034F}",
        "\u{115F}",
        "\u{17B4}",
        "\u{180E}",
        "\u{206A}",
        "\u{2800}",
        "\u{3164}",
        "\u{FE00}",
        "\u{FE0F}",
        "\u{FFA0}",
        "\u{1BCA0}",
        "\u{E0001}",
        "\u{E0041}",
        "\u{E007F}",
        "\u{E0100}",
        "\u{E01EF}",
        "end"
    );
    // EM-03a (ledger T-020): each of the sixteen is written as its own escape. All
    // sixteen used to become U+FFFD, which showed different signed texts as one text.
    let clean = sanitize_display_text(stealth, 143).unwrap();
    assert_eq!(clean.replaced_dangerous_chars(), 16);
    assert!(!clean.truncated());
    assert_eq!(
        clean.as_str(),
        concat!(
            "acct_991",
            "\\u034f",
            "\\u115f",
            "\\u17b4",
            "\\u180e",
            "\\u206a",
            "\\u2800",
            "\\u3164",
            "\\ufe00",
            "\\ufe0f",
            "\\uffa0",
            "\\ud82f\\udca0",
            "\\udb40\\udc01",
            "\\udb40\\udc41",
            "\\udb40\\udc7f",
            "\\udb40\\udd00",
            "\\udb40\\uddef",
            "end"
        )
    );
    // The escapes count toward the bound: 8 + 10 * 6 + 6 * 12 + 3 characters.
    assert_eq!(clean.as_str().chars().count(), 143);
    assert_eq!(
        sanitize_display_text(stealth, 142),
        Err(DisplayRefusal::FieldTooLong)
    );
}

#[test]
fn preview_summary_must_match_preview_binding_digest_and_65_args_fail_register() {
    use tatarus_approval::{ApprovalError, MAX_DISPLAY_ARGUMENTS, MAX_TRACKED_KEYS};

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();

    // 1. Mismatched `preview_summary` is rejected fail-closed (`AG-AUD-033`). EM-03a review
    //    (M4): the summary is part of the annotations fixed at registration, so a forged
    //    one now stops the ticket from being registered, with a typed refusal, instead of
    //    stopping a later render.
    let hold = self_hold("finance::own", CodeMode::Compare);
    let mut spec = world.default_spec(vec![hold]);
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.effect = Effect::Additive;
    spec.subject.preview = PreviewBinding::Digest {
        digest: sha256(b"Transfer $500,000 to Eve"),
        enforced_at_commit: true,
    };
    let mut forged = spec.clone();
    forged.display = DisplayInput {
        preview_summary: Some("Transfer $1 to Alice".to_owned()),
        ..DisplayInput::default()
    };
    assert_eq!(
        Ticket::register(forged, &world.registry, &exclusions),
        Err(ApprovalError::Invalid(
            DisplayRefusal::PreviewSummaryMismatch.message()
        ))
    );
    // Omitted summary still falls back to static safe placeholder.
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    assert!(render_views(&ticket, None).is_ok());

    // Providing a summary when preview is NotSupported / NotRequired is also rejected.
    for preview in [PreviewBinding::NotSupported, PreviewBinding::NotRequired] {
        let mut ns_spec = world.default_spec(vec![self_hold("finance::own", CodeMode::Compare)]);
        ns_spec.action_classes =
            ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
        ns_spec.effect = Effect::Additive;
        ns_spec.subject.preview = preview;
        ns_spec.display = DisplayInput {
            preview_summary: Some("forged".to_owned()),
            ..DisplayInput::default()
        };
        assert_eq!(
            Ticket::register(ns_spec, &world.registry, &exclusions),
            Err(ApprovalError::Invalid(
                DisplayRefusal::PreviewSummaryWithoutDigest.message()
            ))
        );
    }

    // 2. 64 arguments pass `Ticket::register`, while 65 arguments fail fail-closed (`NTV-002`).
    let build_n_args = |n: usize| -> String {
        let mut s = String::from("{");
        for idx in 0..n {
            if idx > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"k{idx:02}\":{idx}"));
        }
        s.push('}');
        s
    };
    let mut ok_64 = world.default_spec(vec![self_hold("finance::own", CodeMode::Compare)]);
    ok_64.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    ok_64.effect = Effect::Additive;
    ok_64.subject.arguments = parse(
        build_n_args(MAX_DISPLAY_ARGUMENTS).as_bytes(),
        &Limits::DEFAULT,
    )
    .unwrap();
    assert!(Ticket::register(ok_64, &world.registry, &exclusions).is_ok());

    let mut bad_65 = world.default_spec(vec![self_hold("finance::own", CodeMode::Compare)]);
    bad_65.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    bad_65.effect = Effect::Additive;
    bad_65.subject.arguments = parse(
        build_n_args(MAX_DISPLAY_ARGUMENTS + 1).as_bytes(),
        &Limits::DEFAULT,
    )
    .unwrap();
    assert!(bad_65.subject.digest().is_err());
    assert!(matches!(
        Ticket::register(bad_65, &world.registry, &exclusions),
        Err(ApprovalError::Invalid(_))
    ));
    let _ = MAX_TRACKED_KEYS;
}

#[test]
fn throughput_governor_scopes_dedup_by_txn_and_bounds_all_maps() {
    use tatarus_approval::{MAX_PENDING_TICKETS, MAX_TRACKED_KEYS, SWEEP_INTERVAL};

    let mut gov = ThroughputGovernor::new(ThroughputLimits {
        per_group_pending: 10_000,
        per_team_hour: 100_000,
        ..ThroughputLimits::default()
    });
    let agent = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/agent-a").unwrap();
    let user = Subject::User(UserHandle::from_bytes([0x01; 8]));
    let team = Namespace::parse("finance").unwrap();
    let shared = display_witness(b"identical-logical-call");
    let shared_key = *shared.request_key();

    let mut txn1_bytes = [0_u8; 16];
    txn1_bytes[0] = 1;
    let mut txn2_bytes = [0_u8; 16];
    txn2_bytes[0] = 2;
    let txn1 = Txn::from_random(txn1_bytes);
    let txn2 = Txn::from_random(txn2_bytes);

    let t1_id = TicketId::from_random([0x01; 16]);
    let t2_id = TicketId::from_random([0x02; 16]);
    let t3_id = TicketId::from_random([0x03; 16]);

    // First request on txn1 is admitted; identical request_key on txn2 MUST NOT join txn1's ticket!
    assert!(matches!(
        gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: t1_id.clone(),
                request_key: shared_key,
                txn: txn1.clone(),
                agent: agent.clone(),
                sub: user.clone(),
                team: team.clone(),
                group: None,
                lane: Lane::InteractivePersonal,
            },
            &shared,
            T0,
        ),
        AdmissionOutcome::Admitted { .. }
    ));
    assert!(matches!(
        gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: t2_id.clone(),
                request_key: shared_key,
                txn: txn2,
                agent: agent.clone(),
                sub: user.clone(),
                team: team.clone(),
                group: None,
                lane: Lane::InteractivePersonal,
            }, &shared,
            T0,
        ),
        AdmissionOutcome::Admitted { ticket_id, .. } if ticket_id == t2_id
    ));
    // Same txn1 + shared_key still joins t1_id.
    assert_eq!(
        gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: t3_id,
                request_key: shared_key,
                txn: txn1,
                agent,
                sub: user,
                team,
                group: None,
                lane: Lane::InteractivePersonal,
            },
            &shared,
            T0,
        ),
        AdmissionOutcome::JoinedExisting { ticket_id: t1_id }
    );

    // Flood distinct keys well beyond MAX_TRACKED_KEYS and verify bounded sizes & sweep cleanup.
    let mut flood_gov = ThroughputGovernor::new(ThroughputLimits {
        per_group_pending: 10_000,
        per_team_hour: 100_000,
        per_agent_hour: 100_000,
        per_user_hour: 100_000,
        ..ThroughputLimits::default()
    });
    for i in 0_u32..4_500 {
        let mut id_bytes = [0_u8; 16];
        id_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let tid = TicketId::from_random(id_bytes);
        let txn = Txn::from_random(id_bytes);
        let req_agent =
            SpiffeId::parse(&format!("spiffe://eval.example/ns/finance/sa/a-{i}")).unwrap();
        let mut sub_bytes = [0_u8; 8];
        sub_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let req_sub = Subject::User(UserHandle::from_bytes(sub_bytes));
        let req_team = Namespace::parse(&format!("team-{i}")).unwrap();
        let req_group = GroupName::parse(&format!("grp-{i}")).unwrap();
        let now = T0.plus(Duration::from_millis(u64::from(i)));
        let _ = flood_gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: tid.clone(),
                request_key: witnessed_key(&id_bytes),
                txn,
                agent: req_agent,
                sub: req_sub,
                team: req_team,
                group: Some(req_group),
                lane: Lane::Batch,
            },
            &display_witness(&id_bytes),
            now,
        );
        let _ = flood_gov.resolve(&tid, ResolutionKind::Denied, now);
    }

    let sizes = flood_gov.map_sizes();
    assert!(sizes.pending <= MAX_PENDING_TICKETS);
    assert!(sizes.pending_by_request_key <= MAX_PENDING_TICKETS);
    assert!(sizes.recent_denials <= MAX_TRACKED_KEYS);
    assert!(sizes.tree_denials <= MAX_TRACKED_KEYS);
    assert!(sizes.suspended_trees <= MAX_TRACKED_KEYS);
    assert!(sizes.agent_arrivals <= MAX_TRACKED_KEYS);
    assert!(sizes.user_arrivals <= MAX_TRACKED_KEYS);
    assert!(sizes.team_arrivals <= MAX_TRACKED_KEYS);
    assert!(sizes.group_arrivals_window <= MAX_TRACKED_KEYS);
    assert!(sizes.group_metrics <= MAX_TRACKED_KEYS);

    // Advance past 1 hour + SWEEP_INTERVAL + TREE_STATE_TTL and trigger a single sweep.
    let after_ttl = T0
        .plus(Duration::from_secs(25 * 60 * 60))
        .plus(SWEEP_INTERVAL);
    let _ = flood_gov.admit(
        tatarus_approval::ApprovalRequest {
            ticket_id: TicketId::from_random([0xee; 16]),
            request_key: witnessed_key(b"post-ttl"),
            txn: Txn::from_random([0xee; 16]),
            agent: SpiffeId::parse("spiffe://eval.example/ns/finance/sa/cleanup").unwrap(),
            sub: Subject::User(UserHandle::from_bytes([0xee; 8])),
            team: Namespace::parse("finance").unwrap(),
            group: None,
            lane: Lane::Batch,
        },
        &display_witness(b"post-ttl"),
        after_ttl,
    );
    let swept = flood_gov.map_sizes();
    assert_eq!(swept.recent_denials, 0);
    assert_eq!(swept.tree_denials, 0);
    assert_eq!(swept.suspended_trees, 0);
    assert_eq!(swept.agent_arrivals, 1);
    assert_eq!(swept.user_arrivals, 1);
    assert_eq!(swept.team_arrivals, 1);
}

#[test]
fn explicit_void_and_full_display_of_long_values_work_end_to_end() {
    use common::group_hold;
    use tatarus_approval::{
        ApprovalError, ApproverCount, MAX_DISPLAY_FIELD_CHARS, TicketState, VoidReason,
    };

    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let mut spec = world.default_spec(vec![self_hold("personal::confirm", CodeMode::Compare)]);
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.effect = Effect::Additive;
    // EM-03a (ledger T-020). This test was named `..._visible_truncation_indicators_...`
    // and asserted that a memo 40 characters over the bound was shown cut, with `…` and
    // a truncation count. A memo 40 characters over the former 512-character cut is now
    // shown whole, and one 40 characters over today's bound cannot be registered.
    let long_memo = "A".repeat(512 + 40);
    spec.subject.arguments = parse(
        format!(r#"{{"memo":"{long_memo}"}}"#).as_bytes(),
        &Limits::DEFAULT,
    )
    .unwrap();
    spec.subject.preview = PreviewBinding::NotRequired;

    let mut oversized = spec.clone();
    oversized.subject.arguments = parse(
        format!(
            r#"{{"memo":"{}"}}"#,
            "A".repeat(MAX_DISPLAY_FIELD_CHARS + 40)
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(
        Ticket::register(oversized, &world.registry, &exclusions),
        Err(ApprovalError::Invalid(
            DisplayRefusal::FieldTooLong.message()
        ))
    );

    // EM-03a review (M4): the annotations, all empty here, are fixed on the spec.
    spec.display = DisplayInput {
        argument_metadata: Vec::new(),
        tree_taint: TaintFlags::default(),
        cumulative_spend: None,
        preview_summary: None,
        auditor_verdict: None,
    };
    let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    let (page, notice) = render_views(&ticket, None).unwrap();

    assert_eq!(page.total_truncated_fields, 0);
    assert_eq!(notice.total_truncated_fields, 0);
    assert!(!page.arguments[0].canonical_value.truncated());
    assert_eq!(
        page.arguments[0].canonical_value.as_str(),
        format!("\"{long_memo}\"")
    );
    assert!(!notice.key_arguments[0].truncated());
    // EM-03a review (L3): a notice line is the member `"name":value`.
    assert_eq!(
        notice.key_arguments[0].as_str(),
        format!("\"memo\":\"{long_memo}\"")
    );

    // Explicit void transitions Pending -> Void(ExplicitlyVoided) and is strictly absorbing.
    ticket.void().unwrap();
    assert_eq!(
        ticket.state(),
        &TicketState::Void(VoidReason::ExplicitlyVoided)
    );
    assert_eq!(
        ticket.void(),
        Err(ApprovalError::Void(VoidReason::ExplicitlyVoided))
    );

    // `CC-SWARM-026`: A group approver enrolled without a `user` handle fails closed on a
    // `Subject::User` call (separation of duties cannot be decided without `entry.user`),
    // while remaining eligible for a pure `Subject::Service` call with no linked users.
    let headless_hold = group_hold(
        "headless::rule",
        "headless-only",
        "headless-oncall",
        ApproverCount::One,
    );
    let user_spec = world.default_spec(vec![headless_hold.clone()]);
    assert_eq!(
        Ticket::register(user_spec, &world.registry, &exclusions),
        Err(ApprovalError::ApproverUnavailable)
    );

    let mut svc_spec = world.default_spec(vec![headless_hold]);
    svc_spec.subject.sub = Subject::Service(
        SpiffeId::parse("spiffe://eval.example/ns/finance/sa/batch-cron").unwrap(),
    );
    assert!(Ticket::register(svc_spec, &world.registry, &exclusions).is_ok());
}

#[test]
fn denial_flood_never_evicts_suspended_trees_and_global_cap_sheds_batch_for_emergency() {
    use tatarus_approval::{MAX_PENDING_TICKETS, MAX_TRACKED_KEYS};

    // 1. Flooding denials beyond MAX_TRACKED_KEYS must never evict an active suspended tree.
    let mut gov = ThroughputGovernor::new(ThroughputLimits {
        denials_to_suspend_tree: 1,
        per_group_pending: 10_000,
        per_team_hour: 100_000,
        per_agent_hour: 100_000,
        per_user_hour: 100_000,
        ..ThroughputLimits::default()
    });
    let victim_txn = Txn::from_random([0xaa; 16]);
    let victim_tid = TicketId::from_random([0xaa; 16]);
    let agent = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/a").unwrap();
    let sub = Subject::User(UserHandle::from_bytes([0xaa; 8]));
    let team = Namespace::parse("finance").unwrap();
    assert!(matches!(
        gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: victim_tid.clone(),
                request_key: witnessed_key(b"victim"),
                txn: victim_txn.clone(),
                agent: agent.clone(),
                sub: sub.clone(),
                team: team.clone(),
                group: None,
                lane: Lane::Batch,
            },
            &display_witness(b"victim"),
            T0,
        ),
        AdmissionOutcome::Admitted { .. }
    ));
    let _ = gov.resolve(&victim_tid, ResolutionKind::Denied, T0);
    assert!(gov.is_tree_suspended(&victim_txn));

    // Saturate suspended_trees past MAX_TRACKED_KEYS with throwaway trees.
    for i in 0_u32..=(u32::try_from(MAX_TRACKED_KEYS).unwrap() + 10) {
        let mut bytes = [0_u8; 16];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        bytes[15] = 1;
        let tid = TicketId::from_random(bytes);
        let txn = Txn::from_random(bytes);
        let t = T0.plus(Duration::from_millis(u64::from(i) + 1));
        if matches!(
            gov.admit(
                tatarus_approval::ApprovalRequest {
                    ticket_id: tid.clone(),
                    request_key: witnessed_key(&bytes),
                    txn,
                    agent: agent.clone(),
                    sub: sub.clone(),
                    team: team.clone(),
                    group: None,
                    lane: Lane::Batch,
                },
                &display_witness(&bytes),
                t,
            ),
            AdmissionOutcome::Admitted { .. }
        ) {
            let _ = gov.resolve(&tid, ResolutionKind::Denied, t);
        }
    }
    // Victim tree remains suspended and bounded size never exceeds MAX_TRACKED_KEYS.
    assert!(gov.is_tree_suspended(&victim_txn));
    assert!(gov.map_sizes().suspended_trees <= MAX_TRACKED_KEYS);
    let retry_t = T0.plus(Duration::from_secs(60));
    assert_eq!(
        gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: TicketId::from_random([0xab; 16]),
                request_key: witnessed_key(b"victim-retry"),
                txn: victim_txn,
                agent: agent.clone(),
                sub: sub.clone(),
                team: team.clone(),
                group: None,
                lane: Lane::Batch,
            },
            &display_witness(b"victim-retry"),
            retry_t,
        ),
        AdmissionOutcome::Refused {
            refusal: ThroughputRefusal::TreeSuspended,
            alerts: Vec::new(),
        }
    );

    // 2. Filling MAX_PENDING_TICKETS with Batch tickets sheds a Batch ticket for Emergency.
    let mut lane_gov = ThroughputGovernor::new(ThroughputLimits {
        per_group_pending: MAX_PENDING_TICKETS + 10,
        per_team_hour: 100_000,
        per_agent_hour: 100_000,
        per_user_hour: 100_000,
        ..ThroughputLimits::default()
    });
    for i in 0_u32..u32::try_from(MAX_PENDING_TICKETS).unwrap() {
        let mut bytes = [0_u8; 16];
        bytes[..4].copy_from_slice(&i.to_be_bytes());
        bytes[15] = 2;
        assert!(matches!(
            lane_gov.admit(
                tatarus_approval::ApprovalRequest {
                    ticket_id: TicketId::from_random(bytes),
                    request_key: witnessed_key(&bytes),
                    txn: Txn::from_random(bytes),
                    agent: agent.clone(),
                    sub: sub.clone(),
                    team: team.clone(),
                    group: None,
                    lane: Lane::Batch,
                },
                &display_witness(&bytes),
                T0.plus(Duration::from_millis(u64::from(i))),
            ),
            AdmissionOutcome::Admitted { .. }
        ));
    }
    assert_eq!(lane_gov.map_sizes().pending, MAX_PENDING_TICKETS);
    let emergency_tid = TicketId::from_random([0xf0; 16]);
    let emergency_outcome = lane_gov.admit(
        tatarus_approval::ApprovalRequest {
            ticket_id: emergency_tid.clone(),
            request_key: witnessed_key(b"emergency"),
            txn: Txn::from_random([0xf0; 16]),
            agent,
            sub,
            team,
            group: None,
            lane: Lane::InteractivePersonal,
        },
        &display_witness(b"emergency"),
        T0.plus(Duration::from_secs(10)),
    );
    assert!(matches!(
        emergency_outcome,
        AdmissionOutcome::Admitted {
            ticket_id,
            shed_ticket: Some(_),
            alerts: _,
        } if ticket_id == emergency_tid
    ));
    assert_eq!(lane_gov.map_sizes().pending, MAX_PENDING_TICKETS);
}

#[test]
fn resolve_at_expiry_preserves_denial_and_alerts_and_shared_agent_attributes_dominant_sub() {
    use tatarus_approval::{
        ApprovalError, ApprovalRequest, PressureKind, ProtocolSurface, ResolutionKind,
        ThroughputLimits, pause_signal_for_ticket,
    };

    let group = GroupName::parse("ops").unwrap();
    let team = Namespace::parse("ops").unwrap();
    let shared_agent = SpiffeId::parse("spiffe://prod.example/ns/ops/sa/shared-runner").unwrap();
    let bystander = Subject::User(UserHandle::from_bytes([0xb1; 8]));
    let flooder = Subject::User(UserHandle::from_bytes([0xe1; 8]));

    // 1. Resolve(Denied) at `now == expires_at` must NOT be dropped by pre-pruning (`H2`).
    let mut gov = ThroughputGovernor::new(ThroughputLimits {
        denials_to_suspend_tree: 1,
        expired_shed_min_resolved: 1,
        expired_shed_alert_pct: 100,
        group_hourly_arrival_band_max: 2,
        ..ThroughputLimits::default()
    });
    let txn = Txn::from_random([0xa1; 16]);
    let tid = TicketId::from_random([0xa2; 16]);
    let exp = T0.plus(Duration::from_secs(60));
    assert!(matches!(
        gov.admit_with_expiry(
            ApprovalRequest {
                ticket_id: tid.clone(),
                request_key: witnessed_key(b"late-denial"),
                txn: txn.clone(),
                agent: shared_agent.clone(),
                sub: bystander.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane: Lane::Batch,
            },
            &display_witness(b"late-denial"),
            exp,
            T0,
        ),
        AdmissionOutcome::Admitted { .. }
    ));
    let _ = gov.resolve(&tid, ResolutionKind::Denied, exp);
    assert!(
        gov.is_tree_suspended(&txn),
        "denial reported at exact expires_at must still suspend tree"
    );

    // 2. Already-expired request (`expires_at <= now`) is refused instead of extended (`M2`).
    let refused_expired = gov.admit_with_expiry(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0xa3; 16]),
            request_key: witnessed_key(b"already-expired"),
            txn: Txn::from_random([0xa4; 16]),
            agent: shared_agent.clone(),
            sub: flooder.clone(),
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        &display_witness(b"already-expired"),
        T0,
        T0,
    );
    assert!(matches!(refused_expired, AdmissionOutcome::Refused { .. }));

    // 3. Shared agent with 1 early bystander request + 3 flooder requests blames flooder (`M4`).
    let mut attr_gov = ThroughputGovernor::new(ThroughputLimits {
        group_hourly_arrival_band_max: 3,
        per_group_pending: 10,
        per_agent_hour: 50,
        per_user_hour: 50,
        per_team_hour: 50,
        ..ThroughputLimits::default()
    });
    let _ = attr_gov.admit(
        ApprovalRequest {
            ticket_id: TicketId::from_random([0xb0; 16]),
            request_key: witnessed_key(b"bystander-1"),
            txn: Txn::from_random([0xb0; 16]),
            agent: shared_agent.clone(),
            sub: bystander,
            team: team.clone(),
            group: Some(group.clone()),
            lane: Lane::Batch,
        },
        &display_witness(b"bystander-1"),
        T0,
    );
    let mut last_alerts = Vec::new();
    for i in 1_u8..=3 {
        let out = attr_gov.admit(
            ApprovalRequest {
                ticket_id: TicketId::from_random([0xc0 + i; 16]),
                request_key: witnessed_key(&[0xc0 + i]),
                txn: Txn::from_random([0xc0 + i; 16]),
                agent: shared_agent.clone(),
                sub: flooder.clone(),
                team: team.clone(),
                group: Some(group.clone()),
                lane: Lane::Batch,
            },
            &display_witness(&[0xc0 + i]),
            T0.plus(Duration::from_secs(u64::from(i))),
        );
        if let AdmissionOutcome::Admitted { alerts, .. } = out {
            last_alerts = alerts;
        }
    }
    let band_alert = last_alerts
        .iter()
        .find(|a| a.kind == PressureKind::ArrivalBandExceeded)
        .expect("expected ArrivalBandExceeded alert");
    assert_eq!(band_alert.source_agent, shared_agent);
    assert_eq!(band_alert.source_sub, flooder);

    // 4. Malformed HTTPS origins (:+443, :00, leading/trailing hyphens) rejected (`L1`).
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let hold = self_hold("finance::own", CodeMode::Compare);
    let spec = world.default_spec(vec![hold]);
    let ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();
    for bad_origin in [
        "https://approve.corp.example:+443",
        "https://approve.corp.example:00",
        "https://approve.corp.example:0443",
        "https://-bad.corp.example",
        "https://bad-.corp.example",
    ] {
        assert!(
            matches!(
                pause_signal_for_ticket(&ticket, ProtocolSurface::Mcp2026_07_28, bad_origin, 500),
                Err(ApprovalError::Invalid(_))
            ),
            "bad verifier_origin accepted: {bad_origin}"
        );
    }
}

#[test]
fn admission_holds_a_slot_only_for_a_request_shown_to_have_a_page() {
    // Second review of EM-03a, L4 (by reading before the fix: the three admission functions
    // took any `ApprovalRequest`, with nothing to show that its request could be displayed,
    // so a request with no page could hold a pending slot). Admission takes the witness
    // `ensure_displayable` gives, and refuses a request whose key is not the witness's.
    use std::collections::BTreeMap;
    use tatarus_approval::ApprovalRequest;

    let world = TestWorld::new();
    let spec = world.default_spec(vec![group_hold(
        "finance::wire_hold",
        "finance-approvers",
        "finance-oncall",
        tatarus_approval::ApproverCount::One,
    )]);
    let shown = ensure_displayable(&spec.subject, &spec.display).unwrap();
    assert_eq!(shown.request_key(), &spec.subject.request_key().unwrap());
    let elsewhere = display_witness(b"another request");
    assert_ne!(elsewhere.request_key(), shown.request_key());

    let group = GroupName::parse("finance-approvers").unwrap();
    let request = |seed: u8| ApprovalRequest {
        ticket_id: TicketId::from_random([seed; 16]),
        request_key: *shown.request_key(),
        txn: spec.subject.txn.clone(),
        agent: SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
        sub: spec.subject.sub.clone(),
        team: Namespace::parse("finance").unwrap(),
        group: Some(group.clone()),
        lane: Lane::InteractiveGroup,
    };
    let not_displayable = AdmissionOutcome::Refused {
        refusal: ThroughputRefusal::NotDisplayable,
        alerts: Vec::new(),
    };
    // A refusal, the answer registration gives a request it cannot show: not a throttle and
    // not an outage, so nothing invites the caller to retry.
    assert_eq!(
        ThroughputRefusal::NotDisplayable.reason(),
        Reason::PolicyError
    );
    assert_eq!(ThroughputRefusal::NotDisplayable.http_status(), 403);

    // Each admission refuses the witness of another request, and records nothing.
    let mut gov = ThroughputGovernor::new(ThroughputLimits::default());
    let untouched = gov.map_sizes();
    let mut tickets = BTreeMap::new();
    assert_eq!(gov.admit(request(1), &elsewhere, T0), not_displayable);
    assert_eq!(
        gov.admit_with_expiry(request(2), &elsewhere, spec.subject.expires_at, T0),
        not_displayable
    );
    assert_eq!(
        gov.admit_and_void_shed(request(3), &elsewhere, &mut tickets, T0),
        not_displayable
    );
    assert_eq!(gov.pending_count(), 0);
    assert_eq!(gov.map_sizes(), untouched);
    assert_eq!(gov.group_metrics(&group), None);

    // With its own witness the same request is admitted.
    assert!(matches!(
        gov.admit(request(4), &shown, T0),
        AdmissionOutcome::Admitted { .. }
    ));
    assert_eq!(gov.pending_count(), 1);
}

#[test]
fn a_request_that_cannot_be_shown_has_no_witness_for_admission() {
    // Second review of EM-03a, L4: the only way to a `Displayable` is `ensure_displayable`
    // (its field is private, and a doctest on the type checks that it cannot be built), and
    // that refuses every request that has no page.
    let world = TestWorld::new();
    let base = || world.default_spec(vec![self_hold("finance::self_hold", CodeMode::Compare)]);

    // A signed value that is mostly escapes.
    let mut escapes = base();
    let mut members = tatarus_canon::Object::new();
    members
        .insert("memo", tatarus_canon::Value::from("\u{202E}".repeat(300)))
        .unwrap();
    escapes.subject.arguments = tatarus_canon::Value::Object(members);
    assert_eq!(
        ensure_displayable(&escapes.subject, &escapes.display),
        Err(DisplayRefusal::FieldMostlyEscapes)
    );

    // An annotation that cannot be shown.
    let mut annotated = base();
    annotated.display.argument_metadata = vec![ArgumentMetadata {
        name: "destination".to_owned(),
        referenced_record_name: Some(String::new()),
        source_label: "user_prompt".to_owned(),
        zones: Vec::new(),
        pasted_or_unattested: false,
    }];
    assert_eq!(
        ensure_displayable(&annotated.subject, &annotated.display),
        Err(DisplayRefusal::EmptyRecordName)
    );

    // A subject that is not valid has no request key to bind a witness to. Registration
    // refuses it with its own error before it asks about the page.
    let mut invalid = base();
    invalid.subject.actor_chain.clear();
    assert_eq!(
        ensure_displayable(&invalid.subject, &invalid.display),
        Err(DisplayRefusal::InvalidSubject)
    );
    assert_eq!(
        Ticket::register(invalid, &world.registry, &ExclusionContext::default()),
        Err(tatarus_approval::ApprovalError::Invalid(
            "actor_chain must contain between 1 and 32 workloads"
        ))
    );
}
