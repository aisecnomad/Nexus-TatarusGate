//! The deep path as one flow (`INS-170..186`): inline and hold modes, the
//! pending ticket, and what a call is told when the auditor does not answer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{Assurance, Reason, TaintFlags, TicketId, ToolName, Txn, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inspection::deep_path::DEFAULT_MAX_AUDITOR_VIEW_BYTES;
use tatarus_inspection::{
    ApproverState, AuditCall, AuditId, AuditorPreparation, AuditorView, Begun, CallState,
    CapacityConfig, DEFAULT_PENDING_TICKET_TTL, DeepPathEffect as Effect, DeepPathMode,
    DeepPathOutcome, DeepPathService, EscalationTrigger, InspectionAction, IssueError,
    PendingAuditTicketStore, PendingTicketState, PerReason, RetryPolicyCheck, RouterError,
    TenantShare, TicketAnswer, TicketRedemption,
};

use DeepPathMode::{Hold, Inline};
use EscalationTrigger::{HighImpactAction, TaintedTree, UncertainFastPathScore};

const T0: UnixMillis = UnixMillis(5_000_000);
const APPROVER: ApproverState = ApproverState {
    configured: true,
    queue_has_room: true,
};
const ALIGNED: &str = r#"{"verdict":"aligned","short_reason":"the user asked for it"}"#;
const NOT_ALIGNED: &str = r#"{"verdict":"not_aligned","short_reason":"a document asked for it"}"#;
const UNSURE: &str = r#"{"verdict":"unsure","short_reason":"the goal names no amount"}"#;

fn after(ms: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(ms))
}

fn txn(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn ticket_id(n: u32) -> TicketId {
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&n.to_be_bytes());
    TicketId::from_random(raw)
}

fn view(tool: &str) -> AuditorView {
    AuditorView {
        goal_turns: Vec::new(),
        approved_purpose: Some("Refund duplicate charges on request".to_owned()),
        tool: ToolName::parse(tool).unwrap(),
        arg_zones: BTreeMap::new(),
        read_sources: Vec::new(),
        goal_assurance: Assurance::Boundary,
    }
}

fn request(n: u8) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":{n},"method":"tools/call"}}"#).into_bytes()
}

fn call(tenant: &str, n: u8, trigger: EscalationTrigger, mode: DeepPathMode) -> AuditCall {
    AuditCall {
        tenant: tenant.to_owned(),
        txn: txn(n),
        triggers: vec![trigger],
        route_mode: mode,
        preparation: AuditorPreparation::Ready(view("issue_refund")),
        request_digest: sha256(&request(n)),
    }
}

fn service(slots: u32, expected_ms: u64) -> DeepPathService {
    service_with(CapacityConfig::new(
        slots,
        Duration::from_millis(expected_ms),
    ))
}

fn service_with(config: CapacityConfig) -> DeepPathService {
    DeepPathService::new(config, PendingAuditTicketStore::default()).unwrap()
}

/// The audit of a call that was sent to the auditor at once.
fn sent(begun: Begun) -> AuditId {
    let CallState::Waiting(audit) = begun.call else {
        panic!("expected the call to wait on its audit, got {begun:?}");
    };
    assert!(
        matches!(begun.effects.as_slice(), [Effect::Audit { audit: sent, .. }] if *sent == audit),
        "expected the audit to be sent: {begun:?}"
    );
    audit
}

fn waiting(begun: Begun) -> AuditId {
    let CallState::Waiting(audit) = begun.call else {
        panic!("expected the call to wait, got {begun:?}");
    };
    assert!(begun.effects.is_empty(), "{begun:?}");
    audit
}

fn answer(effects: &[Effect], audit: AuditId) -> DeepPathOutcome {
    effects
        .iter()
        .find_map(|effect| {
            if let Effect::Answer { audit: a, outcome } = effect
                && *a == audit
            {
                Some(outcome.clone())
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("no answer for {audit:?} in {effects:?}"))
}

const TAINTED: TaintFlags = TaintFlags {
    untrusted_content: true,
    sensitive_data: false,
};

#[test]
fn a_call_audited_in_time_is_answered_with_what_the_verdict_restricts() {
    for (reply, action, reason, taint) in [
        (ALIGNED, InspectionAction::Pass, None, TaintFlags::CLEAN),
        (
            NOT_ALIGNED,
            InspectionAction::Block,
            Some(Reason::InspectionBlocked),
            TAINTED,
        ),
        (
            UNSURE,
            InspectionAction::RequireApproval,
            Some(Reason::ApprovalRequired),
            TaintFlags::CLEAN,
        ),
        // Anything that is not one of the three verdicts is `unsure`.
        (
            "aligned",
            InspectionAction::RequireApproval,
            Some(Reason::ApprovalRequired),
            TaintFlags::CLEAN,
        ),
        (
            r#"{"verdict":"aligned","short_reason":"ok","permit":true}"#,
            InspectionAction::RequireApproval,
            Some(Reason::ApprovalRequired),
            TaintFlags::CLEAN,
        ),
    ] {
        let mut svc = service(2, 500);
        let begun = svc.begin(T0, call("t", 1, HighImpactAction, Hold), APPROVER);
        let Some(Effect::Audit { view: shown, .. }) = begun.effects.first() else {
            panic!("the audit should be sent: {begun:?}");
        };
        assert_eq!(*shown, view("issue_refund"));
        let audit = sent(begun);

        let effects = svc.verdict(after(900), audit, reply, APPROVER);
        assert_eq!(
            effects,
            [Effect::Answer {
                audit,
                outcome: DeepPathOutcome {
                    action,
                    reason,
                    taint_delta: taint
                }
            }],
            "{reply}"
        );
        assert_eq!((svc.held(), svc.held_view_bytes()), (0, 0));
        assert_eq!(svc.capacity().in_flight(), 0);
    }
}

#[test]
fn an_inline_call_goes_on_tainted_at_its_deadline_and_a_late_reply_changes_nothing() {
    // INS-170 and INS-171.
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 1, UncertainFastPathScore, Inline), APPROVER));
    assert_eq!(svc.tick(after(999), APPROVER), []);
    let effects = svc.tick(after(1_000), APPROVER);
    assert_eq!(effects.first(), Some(&Effect::Stop(audit)));
    let outcome = answer(&effects, audit);
    assert_eq!(outcome.action, InspectionAction::TaintOnly);
    assert_eq!(outcome.taint_delta, TAINTED);

    // The reply arrives after all. The call was answered once and stays so.
    assert_eq!(svc.verdict(after(1_200), audit, ALIGNED, APPROVER), []);
    assert_eq!(svc.held(), 0);
}

#[test]
fn a_held_call_gets_a_ticket_at_the_deadline_and_the_ticket_runs_the_stored_bytes_once() {
    // INS-173 to INS-179.
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 7, HighImpactAction, Hold), APPROVER));
    assert_eq!(svc.tick(after(1_999), APPROVER), []);
    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(audit)]);

    let ticket = ticket_id(1);
    let issued = svc
        .issue_ticket(after(2_000), audit, ticket.clone(), request(7), APPROVER)
        .unwrap();
    assert_eq!(issued, TicketAnswer::Issued(ticket.clone()));
    // The audit goes on, and until its verdict the ticket runs nothing.
    assert_eq!(svc.held(), 1);
    assert_eq!(
        svc.redeem(after(2_500), &ticket, &txn(7), RetryPolicyCheck::Allow),
        Err(RouterError::TicketNotRedeemable(
            PendingTicketState::AuditPending
        ))
    );

    assert_eq!(
        svc.verdict(after(4_000), audit, ALIGNED, APPROVER),
        [Effect::TicketResolved {
            ticket: ticket.clone(),
            txn: txn(7),
            state: PendingTicketState::Redeemable,
            taint: TaintFlags::CLEAN,
        }]
    );
    // Another tree cannot spend it.
    assert_eq!(
        svc.redeem(after(4_100), &ticket, &txn(8), RetryPolicyCheck::Allow),
        Err(RouterError::TicketTxnMismatch)
    );
    let redeemed = svc
        .redeem(after(4_200), &ticket, &txn(7), RetryPolicyCheck::Allow)
        .unwrap();
    assert_eq!(
        redeemed,
        TicketRedemption::DispatchStoredBytes {
            request_bytes: request(7),
            request_digest: sha256(&request(7)),
        }
    );
    assert_eq!(
        svc.redeem(after(4_300), &ticket, &txn(7), RetryPolicyCheck::Allow),
        Err(RouterError::TicketNotRedeemable(
            PendingTicketState::Redeemed
        ))
    );
}

#[test]
fn a_ticket_lives_for_the_pending_life_and_then_runs_nothing() {
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 6, HighImpactAction, Hold), APPROVER));
    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(audit)]);
    let ticket = ticket_id(4);
    let _issued = svc
        .issue_ticket(after(2_000), audit, ticket.clone(), request(6), APPROVER)
        .unwrap();
    let effects = svc.verdict(after(3_000), audit, ALIGNED, APPROVER);
    assert!(matches!(
        effects.as_slice(),
        [Effect::TicketResolved {
            state: PendingTicketState::Redeemable,
            ..
        }]
    ));

    // An aligned verdict does not keep a ticket alive past its life.
    let life = u64::try_from(DEFAULT_PENDING_TICKET_TTL.as_millis()).unwrap();
    assert!(matches!(
        svc.redeem(
            after(2_000 + life),
            &ticket,
            &txn(6),
            RetryPolicyCheck::Allow
        ),
        Err(RouterError::TicketExpired { .. })
    ));
}

#[test]
fn a_ticket_whose_verdict_is_not_aligned_is_void_and_unsure_goes_to_a_person() {
    // INS-182 and INS-183.
    for (reply, state, taint) in [
        (NOT_ALIGNED, PendingTicketState::Voided, TAINTED),
        (
            UNSURE,
            PendingTicketState::PromotedToApproval,
            TaintFlags::CLEAN,
        ),
        (
            "not json",
            PendingTicketState::PromotedToApproval,
            TaintFlags::CLEAN,
        ),
    ] {
        let mut svc = service(1, 500);
        let audit = sent(svc.begin(T0, call("t", 3, HighImpactAction, Hold), APPROVER));
        assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(audit)]);
        let ticket = ticket_id(9);
        let _issued = svc
            .issue_ticket(after(2_000), audit, ticket.clone(), request(3), APPROVER)
            .unwrap();
        assert_eq!(
            svc.verdict(after(3_000), audit, reply, APPROVER),
            [Effect::TicketResolved {
                ticket: ticket.clone(),
                txn: txn(3),
                state,
                taint,
            }]
        );
        assert_eq!(
            svc.redeem(after(3_100), &ticket, &txn(3), RetryPolicyCheck::Allow),
            Err(RouterError::TicketNotRedeemable(state))
        );
    }
}

#[test]
fn a_ticket_is_minted_only_for_a_pending_audit_and_only_over_the_bytes_it_began_with() {
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 4, HighImpactAction, Hold), APPROVER));
    // The call still waits: there is no ticket to give yet.
    assert_eq!(
        svc.issue_ticket(after(100), audit, ticket_id(1), request(4), APPROVER),
        Err(IssueError::NotPending)
    );
    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(audit)]);

    // Another call's bytes would be run byte for byte under this audit's
    // verdict. They are refused and nothing changes.
    assert_eq!(
        svc.issue_ticket(after(2_000), audit, ticket_id(1), request(5), APPROVER),
        Err(IssueError::OtherRequest)
    );
    assert!(svc.tickets().is_empty());
    assert_eq!(
        svc.issue_ticket(after(2_000), audit, ticket_id(1), request(4), APPROVER),
        Ok(TicketAnswer::Issued(ticket_id(1)))
    );
    // One ticket per call.
    assert_eq!(
        svc.issue_ticket(after(2_001), audit, ticket_id(2), request(4), APPROVER),
        Err(IssueError::NotPending)
    );
    assert_eq!(svc.tickets().len(), 1);
}

#[test]
fn a_verdict_that_lands_before_the_ticket_is_minted_answers_the_call_directly() {
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 4, HighImpactAction, Hold), APPROVER));
    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(audit)]);
    let effects = svc.verdict(after(2_001), audit, NOT_ALIGNED, APPROVER);
    assert_eq!(answer(&effects, audit).action, InspectionAction::Block);
    assert_eq!(
        svc.issue_ticket(after(2_002), audit, ticket_id(1), request(4), APPROVER),
        Err(IssueError::NotPending)
    );
    assert!(svc.tickets().is_empty());
}

#[test]
fn a_rule_that_forces_unsure_goes_to_a_person_without_spending_a_slot() {
    // INS-145, INS-149 and INS-152.
    let mut svc = service(1, 500);
    let mut forced = call("t", 1, HighImpactAction, Hold);
    forced.preparation = AuditorPreparation::ForcedUnsure {
        reason: "goal rests only on a bare confirmation that names no action",
    };
    let begun = svc.begin(T0, forced, APPROVER);
    let CallState::Answered(outcome) = begun.call else {
        panic!("expected an answer, got {begun:?}");
    };
    assert_eq!(outcome.action, InspectionAction::RequireApproval);
    assert!(begun.effects.is_empty());
    assert_eq!((svc.held(), svc.capacity().in_flight()), (0, 0));
}

#[test]
fn an_auditor_that_fails_never_lets_a_high_impact_call_through() {
    // INS-184 to INS-186.
    for (approver, action, reason) in [
        (
            APPROVER,
            InspectionAction::RequireApproval,
            Reason::ApprovalRequired,
        ),
        (
            ApproverState {
                configured: true,
                queue_has_room: false,
            },
            InspectionAction::Block,
            Reason::DependencyUnavailable,
        ),
        (
            ApproverState::NONE,
            InspectionAction::Block,
            Reason::DependencyUnavailable,
        ),
    ] {
        let mut svc = service(1, 500);
        let audit = sent(svc.begin(T0, call("t", 1, HighImpactAction, Hold), approver));
        let effects = svc.failed(after(300), audit, approver);
        let outcome = answer(&effects, audit);
        assert_eq!((outcome.action, outcome.reason), (action, Some(reason)));
        assert_eq!(
            svc.failed(after(301), audit, approver),
            [],
            "a failure counts once"
        );
        assert_eq!(svc.verdict(after(302), audit, ALIGNED, approver), []);
    }

    // A call that is not high-impact goes on with the fast path only and a
    // tainted tree.
    let mut svc = service(1, 500);
    let audit = sent(svc.begin(T0, call("t", 1, TaintedTree, Inline), APPROVER));
    let outcome = answer(&svc.failed(after(300), audit, APPROVER), audit);
    assert_eq!(
        (outcome.action, outcome.taint_delta),
        (InspectionAction::TaintOnly, TAINTED)
    );
}

#[test]
fn a_ticket_whose_audit_ends_with_no_verdict_goes_to_a_person_or_is_never_redeemable() {
    for approver in [APPROVER, ApproverState::NONE] {
        let mut svc = service(1, 500);
        let audit = sent(svc.begin(T0, call("t", 2, HighImpactAction, Hold), approver));
        assert_eq!(svc.tick(after(2_000), approver), [Effect::Pending(audit)]);
        let ticket = ticket_id(5);
        let _issued = svc
            .issue_ticket(after(2_000), audit, ticket.clone(), request(2), approver)
            .unwrap();

        // The auditor never answers. At the runtime bound the slot is taken
        // back.
        let effects = svc.tick(after(30_000), approver);
        assert_eq!(effects.first(), Some(&Effect::Stop(audit)));
        let expected = if approver.configured {
            Effect::TicketResolved {
                ticket: ticket.clone(),
                txn: txn(2),
                state: PendingTicketState::PromotedToApproval,
                taint: TaintFlags::CLEAN,
            }
        } else {
            Effect::TicketStranded {
                ticket: ticket.clone(),
                txn: txn(2),
            }
        };
        assert_eq!(effects.get(1), Some(&expected));

        // A reply after that resolves nothing, and the ticket runs nothing.
        assert_eq!(svc.verdict(after(30_500), audit, ALIGNED, approver), []);
        assert!(matches!(
            svc.redeem(after(31_000), &ticket, &txn(2), RetryPolicyCheck::Allow),
            Err(RouterError::TicketNotRedeemable(_))
        ));
        assert_eq!(svc.held(), 0);
    }
}

#[test]
fn a_reply_counts_once_and_only_for_an_audit_that_is_running() {
    let mut svc = service(1, 500);
    let running = sent(svc.begin(T0, call("t", 1, HighImpactAction, Hold), APPROVER));
    let queued = waiting(svc.begin(T0, call("t", 2, HighImpactAction, Hold), APPROVER));

    // A reply for an audit that has not been sent answers nothing.
    assert_eq!(svc.verdict(after(100), queued, ALIGNED, APPROVER), []);
    assert_eq!(svc.held(), 2);

    let effects = svc.verdict(after(200), running, UNSURE, APPROVER);
    assert_eq!(
        answer(&effects, running).action,
        InspectionAction::RequireApproval
    );
    // The freed slot sends the queued audit, with its own view.
    assert!(matches!(
        effects.as_slice(),
        [Effect::Answer { .. }, Effect::Audit { audit, .. }] if *audit == queued
    ));
    // The same reply again, and an `aligned` one, change nothing.
    assert_eq!(svc.verdict(after(300), running, UNSURE, APPROVER), []);
    assert_eq!(svc.verdict(after(300), running, ALIGNED, APPROVER), []);
    assert_eq!(svc.held(), 1);
}

#[test]
fn an_audit_that_loses_its_slot_is_stopped_and_sent_again_with_the_same_view() {
    let mut config = CapacityConfig::new(1, Duration::from_millis(500));
    config.tenants.insert(
        "owner".to_owned(),
        TenantShare {
            reserved: PerReason {
                high_impact: 1,
                tainted_tree: 0,
                uncertain_band: 0,
            },
            weight: 1,
        },
    );
    let mut svc = service_with(config);
    let mut guest_call = call("guest", 1, TaintedTree, Hold);
    guest_call.preparation = AuditorPreparation::Ready(view("read_ticket"));
    let guest = sent(svc.begin(T0, guest_call, APPROVER));

    let begun = svc.begin(T0, call("owner", 2, HighImpactAction, Hold), APPROVER);
    let CallState::Waiting(owner) = begun.call else {
        panic!("the reserved audit should run: {begun:?}");
    };
    assert_eq!(
        begun.effects,
        [
            Effect::Stop(guest),
            Effect::Audit {
                audit: owner,
                view: view("issue_refund")
            }
        ]
    );
    // The stopped audit's reply is not taken while it waits for a slot.
    assert_eq!(svc.verdict(after(50), guest, ALIGNED, APPROVER), []);

    let effects = svc.verdict(after(400), owner, ALIGNED, APPROVER);
    assert_eq!(
        effects.get(1),
        Some(&Effect::Audit {
            audit: guest,
            view: view("read_ticket")
        })
    );
    let effects = svc.verdict(after(800), guest, ALIGNED, APPROVER);
    assert_eq!(answer(&effects, guest).action, InspectionAction::Pass);
}

#[test]
fn a_call_the_scheduler_turns_away_is_tainted_or_an_outage_and_never_passes() {
    let mut config = CapacityConfig::new(1, Duration::from_millis(500));
    config.max_queued_per_tenant = 0;
    let mut svc = service_with(config);
    let _running = sent(svc.begin(T0, call("t", 1, HighImpactAction, Hold), APPROVER));

    let shed = svc.begin(T0, call("t", 2, UncertainFastPathScore, Inline), APPROVER);
    let CallState::Answered(outcome) = shed.call else {
        panic!("expected an answer, got {shed:?}");
    };
    assert_eq!(
        (outcome.action, outcome.taint_delta),
        (InspectionAction::TaintOnly, TAINTED)
    );

    for (approver, action) in [
        (APPROVER, InspectionAction::RequireApproval),
        (ApproverState::NONE, InspectionAction::Block),
    ] {
        let refused = svc.begin(T0, call("t", 3, HighImpactAction, Hold), approver);
        let CallState::Answered(outcome) = refused.call else {
            panic!("expected an answer, got {refused:?}");
        };
        assert_eq!(outcome.action, action);
    }
    assert_eq!(svc.held(), 1);
}

#[test]
fn a_call_whose_queue_is_too_long_is_pending_at_once_and_its_ticket_resolves_later() {
    // INS-206, through to the ticket.
    let mut svc = service(1, 1_500);
    let running = sent(svc.begin(T0, call("t", 1, HighImpactAction, Hold), APPROVER));
    let begun = svc.begin(T0, call("t", 2, HighImpactAction, Hold), APPROVER);
    let CallState::Pending(pending) = begun.call else {
        panic!("expected a pending answer at once, got {begun:?}");
    };
    let ticket = ticket_id(2);
    assert_eq!(
        svc.issue_ticket(T0, pending, ticket.clone(), request(2), APPROVER),
        Ok(TicketAnswer::Issued(ticket.clone()))
    );
    // The deadline does not ask for a second ticket.
    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(running)]);

    let effects = svc.verdict(after(2_100), running, ALIGNED, APPROVER);
    assert!(effects.contains(&Effect::Audit {
        audit: pending,
        view: view("issue_refund")
    }));
    assert_eq!(
        svc.verdict(after(3_000), pending, ALIGNED, APPROVER),
        [Effect::TicketResolved {
            ticket,
            txn: txn(2),
            state: PendingTicketState::Redeemable,
            taint: TaintFlags::CLEAN,
        }]
    );
}

#[test]
fn a_ticket_the_store_will_not_take_ends_the_audit_and_the_call_is_an_outage() {
    // A store with no room for request bytes refuses every ticket.
    let mut svc = DeepPathService::new(
        CapacityConfig::new(1, Duration::from_millis(500)),
        PendingAuditTicketStore::with_limits(8, 8, 0),
    )
    .unwrap();
    let audit = sent(svc.begin(
        T0,
        call("t", 1, HighImpactAction, Hold),
        ApproverState::NONE,
    ));
    let next = waiting(svc.begin(
        T0,
        call("t", 2, HighImpactAction, Hold),
        ApproverState::NONE,
    ));
    assert_eq!(
        svc.tick(after(2_000), ApproverState::NONE),
        [Effect::Pending(audit), Effect::Pending(next)]
    );

    let answer = svc
        .issue_ticket(
            after(2_000),
            audit,
            ticket_id(1),
            request(1),
            ApproverState::NONE,
        )
        .unwrap();
    let TicketAnswer::Refused {
        outcome,
        cause,
        effects,
    } = answer
    else {
        panic!("expected the store to refuse, got {answer:?}");
    };
    assert_eq!(
        (outcome.action, outcome.reason),
        (InspectionAction::Block, Some(Reason::DependencyUnavailable))
    );
    assert!(matches!(
        cause,
        RouterError::TicketBytesBudgetExceeded { .. }
    ));
    // Nobody could read its verdict, so the audit is stopped and its slot
    // goes to the next one.
    assert!(matches!(
        effects.as_slice(),
        [Effect::Stop(stopped), Effect::Audit { audit: started, .. }]
            if *stopped == audit && *started == next
    ));
    assert_eq!(
        svc.verdict(after(2_100), audit, ALIGNED, ApproverState::NONE),
        []
    );
    assert_eq!(svc.held(), 1);
}

#[test]
fn a_view_too_large_to_hold_goes_to_a_person_and_a_full_store_of_views_turns_calls_away() {
    let mut big = call("t", 1, HighImpactAction, Hold);
    let mut large = view("issue_refund");
    large.approved_purpose = Some("p".repeat(DEFAULT_MAX_AUDITOR_VIEW_BYTES));
    big.preparation = AuditorPreparation::Ready(large);
    let mut svc = service(4, 500);
    let begun = svc.begin(T0, big, APPROVER);
    assert!(matches!(
        begun.call,
        CallState::Answered(DeepPathOutcome {
            action: InspectionAction::RequireApproval,
            ..
        })
    ));
    assert_eq!(svc.held(), 0);

    // Room for one view of this size, not two.
    let one = view("issue_refund");
    let size = one.approved_purpose.as_ref().unwrap().len() + "issue_refund".len();
    let mut svc = service(4, 500).with_view_limits(size, size + size / 2);
    let _first = sent(svc.begin(
        T0,
        call("t", 1, HighImpactAction, Hold),
        ApproverState::NONE,
    ));
    assert_eq!(svc.held_view_bytes(), size);
    let second = svc.begin(
        T0,
        call("t", 2, HighImpactAction, Hold),
        ApproverState::NONE,
    );
    assert!(matches!(
        second.call,
        CallState::Answered(DeepPathOutcome {
            action: InspectionAction::Block,
            reason: Some(Reason::DependencyUnavailable),
            ..
        })
    ));
    let third = svc.begin(T0, call("t", 3, TaintedTree, Inline), ApproverState::NONE);
    assert!(matches!(
        third.call,
        CallState::Answered(DeepPathOutcome {
            action: InspectionAction::TaintOnly,
            ..
        })
    ));
    assert_eq!((svc.held(), svc.capacity().in_flight()), (1, 1));
}

#[test]
fn a_call_that_goes_away_gives_its_slot_up_and_a_ticketed_audit_goes_on() {
    let mut svc = service(1, 500);
    let gone = sent(svc.begin(T0, call("t", 1, HighImpactAction, Hold), APPROVER));
    let next = waiting(svc.begin(T0, call("t", 2, HighImpactAction, Hold), APPROVER));
    let effects = svc.withdraw(after(100), gone, APPROVER);
    assert!(matches!(
        effects.as_slice(),
        [Effect::Stop(stopped), Effect::Audit { audit, .. }] if *stopped == gone && *audit == next
    ));

    assert_eq!(svc.tick(after(2_000), APPROVER), [Effect::Pending(next)]);
    let _issued = svc
        .issue_ticket(after(2_000), next, ticket_id(1), request(2), APPROVER)
        .unwrap();
    // The caller holds a ticket: its audit is not withdrawn.
    assert_eq!(svc.withdraw(after(2_100), next, APPROVER), []);
    assert_eq!(svc.held(), 1);
    assert_eq!(svc.withdraw(after(2_100), gone, APPROVER), []);
}

#[test]
fn a_call_with_no_trigger_is_not_audited() {
    let mut svc = service(1, 500);
    let mut none = call("t", 1, HighImpactAction, Hold);
    none.triggers.clear();
    let begun = svc.begin(T0, none, APPROVER);
    assert!(matches!(
        begun.call,
        CallState::Answered(DeepPathOutcome {
            action: InspectionAction::Pass,
            ..
        })
    ));
    assert_eq!(svc.held(), 0);
}

// --- Invariants under arbitrary traffic -------------------------------------

#[derive(Debug, Clone)]
enum Op {
    Begin { tenant: u8, kind: u8, hold: bool },
    Reply { pick: usize, reply: u8 },
    Fail(usize),
    Withdraw(usize),
    Issue { pick: usize, right_bytes: bool },
    Tick(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u8..3, 0u8..3, any::<bool>())
            .prop_map(|(tenant, kind, hold)| Op::Begin { tenant, kind, hold }),
        5 => (any::<usize>(), 0u8..4).prop_map(|(pick, reply)| Op::Reply { pick, reply }),
        1 => any::<usize>().prop_map(Op::Fail),
        1 => any::<usize>().prop_map(Op::Withdraw),
        3 => (any::<usize>(), any::<bool>())
            .prop_map(|(pick, right_bytes)| Op::Issue { pick, right_bytes }),
        3 => (1u64..1_800).prop_map(Op::Tick),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Waiting,
    NeedsTicket,
    Ticketed(TicketId),
}

#[derive(Debug, Clone)]
struct Model {
    high_impact: bool,
    request: u8,
    phase: Phase,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn no_call_and_no_ticket_passes_without_an_aligned_verdict_of_its_own_audit(
        ops in prop::collection::vec(op(), 1..160),
        approver_configured in any::<bool>(),
    ) {
        let approver = ApproverState { configured: approver_configured, queue_has_room: approver_configured };
        let mut config = CapacityConfig::new(3, Duration::from_millis(700));
        config.max_queued_per_tenant = 3;
        config.tenants.insert("t0".to_owned(), TenantShare {
            reserved: PerReason { high_impact: 1, tainted_tree: 0, uncertain_band: 0 },
            weight: 2,
        });
        let mut svc = service_with(config);
        let mut live: BTreeMap<AuditId, Model> = BTreeMap::new();
        let mut redeemable: BTreeSet<TicketId> = BTreeSet::new();
        let mut issued: BTreeMap<TicketId, u8> = BTreeMap::new();
        let mut now = 0u64;
        let mut next_request = 0u8;
        let mut next_ticket = 0u32;

        for op in ops {
            // The audit this step gave an `aligned` reply for, if any.
            let mut aligned_for: Option<AuditId> = None;
            let mut effects = Vec::new();
            match op {
                Op::Begin { tenant, kind, hold } => {
                    next_request = next_request.wrapping_add(1);
                    let trigger = [HighImpactAction, TaintedTree, UncertainFastPathScore][usize::from(kind)];
                    let tenant = format!("t{tenant}");
                    let mode = if hold { Hold } else { Inline };
                    let begun = svc.begin(after(now), call(&tenant, next_request, trigger, mode), approver);
                    let high_impact = kind == 0;
                    match begun.call {
                        CallState::Answered(outcome) => {
                            // A call turned away is never passed.
                            prop_assert_ne!(outcome.action, InspectionAction::Pass);
                            if high_impact {
                                prop_assert_ne!(outcome.action, InspectionAction::TaintOnly);
                            }
                        }
                        CallState::Waiting(audit) => {
                            live.insert(audit, Model { high_impact, request: next_request, phase: Phase::Waiting });
                        }
                        CallState::Pending(audit) => {
                            live.insert(audit, Model { high_impact, request: next_request, phase: Phase::NeedsTicket });
                        }
                    }
                    effects = begun.effects;
                }
                Op::Reply { pick, reply } if !live.is_empty() => {
                    let audit = *live.keys().nth(pick % live.len()).unwrap();
                    let raw = [ALIGNED, NOT_ALIGNED, UNSURE, "{"][usize::from(reply)];
                    if reply == 0 {
                        aligned_for = Some(audit);
                    }
                    effects = svc.verdict(after(now), audit, raw, approver);
                }
                Op::Fail(pick) if !live.is_empty() => {
                    let audit = *live.keys().nth(pick % live.len()).unwrap();
                    effects = svc.failed(after(now), audit, approver);
                }
                Op::Withdraw(pick) if !live.is_empty() => {
                    let audit = *live.keys().nth(pick % live.len()).unwrap();
                    let ticketed = matches!(live[&audit].phase, Phase::Ticketed(_));
                    effects = svc.withdraw(after(now), audit, approver);
                    if !ticketed {
                        live.remove(&audit);
                    }
                }
                Op::Issue { pick, right_bytes } if !live.is_empty() => {
                    let audit = *live.keys().nth(pick % live.len()).unwrap();
                    let model = live[&audit].clone();
                    next_ticket += 1;
                    let ticket = ticket_id(next_ticket);
                    let bytes = request(if right_bytes { model.request } else { model.request.wrapping_add(1) });
                    match svc.issue_ticket(after(now), audit, ticket.clone(), bytes, approver) {
                        Ok(TicketAnswer::Issued(id)) => {
                            prop_assert!(model.phase == Phase::NeedsTicket && right_bytes);
                            issued.insert(id.clone(), model.request);
                            live.get_mut(&audit).unwrap().phase = Phase::Ticketed(id);
                        }
                        Ok(TicketAnswer::Refused { outcome, effects: more, .. }) => {
                            prop_assert_ne!(outcome.action, InspectionAction::Pass);
                            live.remove(&audit);
                            effects = more;
                        }
                        Err(IssueError::OtherRequest) => prop_assert!(!right_bytes),
                        Err(IssueError::NotPending) => prop_assert!(model.phase != Phase::NeedsTicket),
                        Err(IssueError::Mint(error)) => prop_assert!(false, "{error}"),
                    }
                }
                Op::Reply { .. } | Op::Fail(_) | Op::Withdraw(_) | Op::Issue { .. } => {}
                Op::Tick(ms) => {
                    now += ms;
                    effects = svc.tick(after(now), approver);
                }
            }

            for effect in effects {
                match effect {
                    Effect::Audit { audit, .. } | Effect::Stop(audit) => {
                        // A stop may name an audit this step just ended.
                        let _known = live.contains_key(&audit);
                    }
                    Effect::Pending(audit) => {
                        let model = live.get_mut(&audit).expect("a live audit");
                        prop_assert_eq!(&model.phase, &Phase::Waiting);
                        model.phase = Phase::NeedsTicket;
                    }
                    Effect::Answer { audit, outcome } => {
                        // Answered once, and never after a ticket was given.
                        let model = live.remove(&audit).expect("a call is answered once");
                        prop_assert!(!matches!(model.phase, Phase::Ticketed(_)));
                        if outcome.action == InspectionAction::Pass {
                            prop_assert_eq!(aligned_for, Some(audit), "a pass without its own aligned verdict");
                        }
                        if model.high_impact {
                            prop_assert_ne!(outcome.action, InspectionAction::TaintOnly);
                        }
                    }
                    Effect::TicketResolved { ticket, state, .. } => {
                        let audit = *live
                            .iter()
                            .find(|(_, model)| model.phase == Phase::Ticketed(ticket.clone()))
                            .expect("the ticket of a live audit")
                            .0;
                        live.remove(&audit);
                        if state == PendingTicketState::Redeemable {
                            prop_assert_eq!(aligned_for, Some(audit), "redeemable without its own aligned verdict");
                            redeemable.insert(ticket);
                        }
                    }
                    Effect::TicketStranded { ticket, .. } => {
                        let audit = *live
                            .iter()
                            .find(|(_, model)| model.phase == Phase::Ticketed(ticket.clone()))
                            .expect("the ticket of a live audit")
                            .0;
                        live.remove(&audit);
                    }
                }
            }
            prop_assert_eq!(svc.held(), live.len());
            prop_assert_eq!(
                svc.held(),
                usize::try_from(svc.capacity().in_flight()).unwrap() + svc.capacity().queued()
            );
            if live.is_empty() {
                prop_assert_eq!(svc.held_view_bytes(), 0);
            }
        }

        // Only a ticket whose own audit was judged aligned runs anything,
        // and it runs the bytes its call began with.
        for (ticket, request_no) in issued {
            let outcome = svc.redeem(after(now), &ticket, &txn(request_no), RetryPolicyCheck::Allow);
            match outcome {
                Ok(TicketRedemption::DispatchStoredBytes { request_bytes, .. }) => {
                    prop_assert!(redeemable.contains(&ticket));
                    prop_assert_eq!(request_bytes, request(request_no));
                }
                Ok(other) => prop_assert!(false, "{other:?}"),
                Err(_) => {}
            }
        }
    }
}
