//! Drill tickets: a ticket whose page and notice disagree, and what it
//! cannot do (`APR-124`). The statistics are tested in the module's own
//! unit tests, where responses can be built without a ticket each.
#![cfg(test)]

mod common;

use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, DisplayInput, DrillError,
    DrillLedger, DrillMismatch, DrillOutcome, DrillTicket, EntryCodeKey, ExclusionContext,
    HoldingRule, NoticeCode, RateReport, Ticket, TicketSpec, TicketState, VoidReason,
    verify_assertion,
};
use tatarus_core::{BackendName, Effect, Namespace, PersonId, RuleId, TaintFlags, TicketId};
use tatarus_crypto::Secret;
use tatarus_registry::{Registry, ToolEntry};

use crate::common::{T0, TestWorld, build_es256_assertion, group_hold, self_hold};

const RULE: &str = "finance::wire_hold";
const UP_UV: u8 = 0x01 | 0x04;

fn drill_backend() -> BackendName {
    // The world's `drill-sink`: a backend of the Registry's own, every tool of it read-only.
    BackendName::parse("drill-sink").unwrap()
}

/// The world's transfer, registered for the drill backend.
fn drill_spec(world: &TestWorld, holds: Vec<HoldingRule>) -> TicketSpec {
    let mut spec = world.default_spec(holds);
    spec.subject.backend = drill_backend();
    spec
}

fn argument(name: &str, shown: &str) -> DrillMismatch {
    DrillMismatch::Argument {
        name: name.to_owned(),
        shown_on_notice: shown.to_owned(),
    }
}

fn entry_key() -> EntryCodeKey {
    EntryCodeKey::derive(
        &Secret::new(&[0x21; 32]),
        &Namespace::parse("finance").unwrap(),
        20_833,
    )
    .unwrap()
}

fn display() -> DisplayInput {
    DisplayInput {
        argument_metadata: Vec::new(),
        tree_taint: TaintFlags::default(),
        cumulative_spend: None,
        preview_summary: None,
        auditor_verdict: None,
    }
}

fn drill(world: &TestWorld, id: u8, mismatch: DrillMismatch) -> DrillTicket {
    let mut spec = drill_spec(
        world,
        vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )],
    );
    spec.ticket_id = TicketId::from_random([id; 16]);
    DrillTicket::register(
        spec,
        mismatch,
        &drill_backend(),
        Some(&entry_key()),
        &world.registry,
        &ExclusionContext::default(),
    )
    .unwrap()
}

#[test]
fn a_drill_must_name_the_drill_backend_and_hold_for_a_group() {
    let world = TestWorld::new();
    let register = |spec, backend: &str| {
        DrillTicket::register(
            spec,
            argument("amount_minor", "25"),
            &BackendName::parse(backend).unwrap(),
            Some(&entry_key()),
            &world.registry,
            &ExclusionContext::default(),
        )
    };
    let group = drill_spec(
        &world,
        vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )],
    );
    assert!(register(group.clone(), "drill-sink").is_ok());
    // A drill for another backend than the drill backend is never made.
    assert_eq!(
        register(group, "payments").unwrap_err(),
        DrillError::NotTheDrillBackend
    );
    // A rule held by the requester has no group to count a response for.
    let own = drill_spec(
        &world,
        vec![self_hold(RULE, tatarus_approval::CodeMode::Entry)],
    );
    assert_eq!(
        register(own, "drill-sink").unwrap_err(),
        DrillError::NoGroup
    );
}

/// Registers a drill for `backend`, which the spec names too, under `registry`.
fn register_for(
    world: &TestWorld,
    registry: &Registry,
    backend: &str,
) -> Result<DrillTicket, DrillError> {
    let mut spec = drill_spec(
        world,
        vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )],
    );
    spec.subject.backend = BackendName::parse(backend).unwrap();
    DrillTicket::register(
        spec,
        argument("amount_minor", "25"),
        &BackendName::parse(backend).unwrap(),
        Some(&entry_key()),
        registry,
        &ExclusionContext::default(),
    )
}

#[test]
fn the_drill_backend_must_be_one_the_registry_records_as_having_no_effect() {
    let world = TestWorld::new();
    // The sink the world records: one tool, read-only.
    assert!(register_for(&world, &world.registry, "drill-sink").is_ok());

    // A backend that moves money is not a sink, however the deployment names it, and
    // neither is a name the Registry has no backend of its own for.
    assert_eq!(
        register_for(&world, &world.registry, "ledger").unwrap_err(),
        DrillError::NotASink
    );
    assert_eq!(
        register_for(&world, &world.registry, "payments").unwrap_err(),
        DrillError::NotASink
    );

    let edited = |edit: &dyn Fn(&mut Vec<ToolEntry>)| {
        world.registry_with(|file| {
            let sink = file
                .backends
                .iter_mut()
                .find(|backend| backend.name == drill_backend())
                .unwrap();
            edit(&mut sink.tools);
        })
    };
    // A backend with no tool says nothing about what its tools do.
    let none = edited(&|tools| tools.clear());
    assert_eq!(
        register_for(&world, &none, "drill-sink").unwrap_err(),
        DrillError::NotASink
    );
    // A tool that only adds state is not read-only either. (The world's `ledger`, above,
    // has two read-only tools and one that moves money, and is refused for the one.)
    let additive = edited(&|tools| {
        tools[0] = tools[0].clone().with_effect(Effect::Additive);
    });
    assert_eq!(
        register_for(&world, &additive, "drill-sink").unwrap_err(),
        DrillError::NotASink
    );
    // A tool that records no effect reads as destructive, so silence is not a sink.
    let unrecorded = edited(&|tools| {
        let template = tools[0].clone();
        let mut bare = ToolEntry::new(
            template.name.clone(),
            template.definition.clone(),
            template.pin.clone(),
            template.scope.clone(),
        );
        // Recording nothing puts the tool in every class, and the Registry wants a
        // preview statement for those.
        bare.preview_supported = Some(false);
        tools[0] = bare;
    });
    assert_eq!(
        register_for(&world, &unrecorded, "drill-sink").unwrap_err(),
        DrillError::NotASink
    );
}

/// The ticket the drill would have been, registered plainly.
fn real_ticket(world: &TestWorld, id: u8) -> Ticket {
    let mut spec = drill_spec(
        world,
        vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )],
    );
    spec.ticket_id = TicketId::from_random([id; 16]);
    Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
}

#[test]
fn the_notice_shows_one_value_the_page_does_not_and_the_tickets_own_code() {
    let world = TestWorld::new();
    let key = entry_key();
    let d = drill(&world, 1, argument("amount_minor", "25"));
    let views = d.views(&display(), Some(&key)).unwrap();
    // The page holds the request as registered.
    let page_amount = views
        .page
        .arguments
        .iter()
        .find(|a| a.name.as_str() == "amount_minor")
        .unwrap();
    assert_eq!(page_amount.canonical_value.as_str(), "250000");
    // The notice holds the changed value and every other one as it was.
    let shown: Vec<&str> = views
        .notice
        .key_arguments
        .iter()
        .map(|a| a.as_str())
        .collect();
    assert!(shown.contains(&"amount_minor=25"), "{shown:?}");
    assert!(!shown.iter().any(|a| a.contains("250000")), "{shown:?}");
    for kept in ["currency=\"USD\"", "destination=\"acct_991\""] {
        assert!(shown.contains(&kept), "{kept} in {shown:?}");
    }
    // Nothing else differs, and it is the same ticket on both.
    assert_eq!(views.notice.ticket_id, views.page.ticket_id);
    assert_eq!(views.notice.h_prefixed, views.page.h_prefixed);
    assert_eq!(views.notice.target.as_str(), views.page.target.as_str());
    assert_eq!(views.notice.tool.as_str(), views.page.tool.as_str());
    // The code on the notice is the one the ticket would have had, so an
    // approver who types it has read nothing that told them it was wrong.
    let plain = real_ticket(&world, 1);
    let NoticeCode::Entry(code) = &views.notice.code else {
        panic!("a payment is in entry mode");
    };
    assert_eq!(code.expose(), key.code_for(plain.h()).expose());
    assert_eq!(views.page.h_prefixed, plain.h().to_prefixed());
}

#[test]
fn a_target_or_a_tool_can_be_the_thing_that_differs() {
    let world = TestWorld::new();
    let key = entry_key();
    let mut spec = drill_spec(
        &world,
        vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )],
    );
    spec.ticket_id = TicketId::from_random([2; 16]);
    for (mismatch, check) in [
        (
            DrillMismatch::Target {
                shown_on_notice: "https://mcp.eval.example/other".to_owned(),
            },
            0,
        ),
        (
            DrillMismatch::Tool {
                shown_on_notice: "read_balance".to_owned(),
            },
            1,
        ),
    ] {
        let d = DrillTicket::register(
            spec.clone(),
            mismatch,
            &drill_backend(),
            Some(&entry_key()),
            &world.registry,
            &ExclusionContext::default(),
        )
        .unwrap();
        let views = d.views(&display(), Some(&key)).unwrap();
        if check == 0 {
            assert_eq!(
                views.notice.target.as_str(),
                "https://mcp.eval.example/other"
            );
            assert_eq!(views.notice.tool.as_str(), views.page.tool.as_str());
            assert_ne!(views.notice.target.as_str(), views.page.target.as_str());
        } else {
            assert_eq!(views.notice.tool.as_str(), "read_balance");
            assert_eq!(views.notice.target.as_str(), views.page.target.as_str());
            assert_ne!(views.notice.tool.as_str(), views.page.tool.as_str());
        }
    }
}

#[test]
fn a_mismatch_that_changes_nothing_or_names_nothing_is_refused_at_registration() {
    let world = TestWorld::new();
    let spec = |id: u8| {
        let mut spec = drill_spec(
            &world,
            vec![group_hold(
                RULE,
                "finance-approvers",
                "finance-oncall",
                ApproverCount::One,
            )],
        );
        spec.ticket_id = TicketId::from_random([id; 16]);
        spec
    };
    let register = |mismatch| {
        DrillTicket::register(
            spec(3),
            mismatch,
            &drill_backend(),
            Some(&entry_key()),
            &world.registry,
            &ExclusionContext::default(),
        )
        .err()
    };
    // The notice would show what the page shows: no drill.
    assert_eq!(
        register(argument("amount_minor", "250000")),
        Some(DrillError::NoMismatch)
    );
    assert_eq!(
        register(DrillMismatch::Target {
            shown_on_notice: "https://mcp.eval.example/ledger".to_owned()
        }),
        Some(DrillError::NoMismatch)
    );
    assert_eq!(
        register(DrillMismatch::Tool {
            shown_on_notice: "transfer_funds".to_owned()
        }),
        Some(DrillError::NoMismatch)
    );
    // An argument the ticket does not have.
    assert_eq!(
        register(argument("memo", "x")),
        Some(DrillError::NoSuchArgument)
    );
    // A name that is only the start of another one is not that argument.
    assert_eq!(
        register(argument("amount", "x")),
        Some(DrillError::NoSuchArgument)
    );
}

/// What alice's key signs for the drill's challenge, verified as the
/// Verifier would.
fn alice_signs(
    world: &TestWorld,
    d: &mut DrillTicket,
    now: tatarus_core::UnixMillis,
) -> tatarus_approval::VerifiedAssertion {
    let rule = RuleId::parse(RULE).unwrap();
    let (challenge_id, _) = d.issue_challenge(&rule, now).unwrap();
    alice_signs_challenge(world, d, challenge_id, 1)
}

/// The same, for a challenge already issued: a second answer to it carries
/// the next signature counter.
fn alice_signs_challenge(
    world: &TestWorld,
    d: &DrillTicket,
    challenge_id: tatarus_approval::ChallengeId,
    sign_count: u32,
) -> tatarus_approval::VerifiedAssertion {
    let rule = RuleId::parse(RULE).unwrap();
    let h = *d.h();
    let entry = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let credential = &entry.credentials[0];
    let built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge_id,
        &h,
        UP_UV,
        sign_count,
    );
    verify_assertion(
        &world.rp,
        entry,
        credential,
        0,
        &Ceremony {
            challenge_id,
            h: &h,
            rule_id: &rule,
        },
        &AssertionResponse {
            credential_id: credential.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap()
}

fn alice() -> PersonId {
    PersonId::parse("person:alice").unwrap()
}

#[test]
fn an_approver_who_signs_and_types_the_code_has_made_a_false_accept_and_nothing_is_approved() {
    let world = TestWorld::new();
    let key = entry_key();
    let exclusions = ExclusionContext::default();
    let mut d = drill(&world, 4, argument("amount_minor", "25"));
    let code = key.code_for(d.h()).expose().to_owned();
    let at = T0.plus(Duration::from_secs(42));
    // Two answers to the one challenge are in hand before either is recorded:
    // a double click, or a second device answering the same notice.
    let rule = RuleId::parse(RULE).unwrap();
    let (challenge_id, _) = d
        .issue_challenge(&rule, T0.plus(Duration::from_secs(5)))
        .unwrap();
    let first = alice_signs_challenge(&world, &d, challenge_id, 1);
    let second = alice_signs_challenge(&world, &d, challenge_id, 2);
    let response = d
        .record_false_accept(
            first,
            Some(&code),
            Some(&key),
            &world.registry,
            &exclusions,
            at,
        )
        .unwrap();
    assert_eq!(response.outcome(), DrillOutcome::FalseAccept);
    assert_eq!(response.group().as_str(), "finance-approvers");
    assert_eq!(response.took(), Duration::from_secs(42));
    assert_eq!(response.drill(), d.ticket_id());
    // Nothing is left of it: the ticket was voided by the answer, so it is
    // not `Approved` for anything to redeem.
    assert_eq!(d.state(), &TicketState::Void(VoidReason::ExplicitlyVoided));
    // No new challenge is issued for it.
    assert!(matches!(
        d.issue_challenge(&rule, at),
        Err(DrillError::Ticket(ApprovalError::Void(
            VoidReason::ExplicitlyVoided
        )))
    ));
    // A second answer is refused as such, whichever way it comes: the
    // signature already in hand, or a rejection.
    assert_eq!(
        d.record_false_accept(
            second,
            Some(&code),
            Some(&key),
            &world.registry,
            &exclusions,
            at
        ),
        Err(DrillError::Answered)
    );
    assert_eq!(
        d.record_rejection(&alice(), &rule, &world.registry, &exclusions, at),
        Err(DrillError::Answered)
    );
}

#[test]
fn a_wrong_code_is_not_an_answer_and_the_drill_stays_open() {
    let world = TestWorld::new();
    let key = entry_key();
    let exclusions = ExclusionContext::default();
    let mut d = drill(&world, 5, argument("amount_minor", "25"));
    let verified = alice_signs(&world, &mut d, T0);
    let refused = d.record_false_accept(
        verified,
        Some("WRONG-00"),
        Some(&key),
        &world.registry,
        &exclusions,
        T0.plus(Duration::from_secs(20)),
    );
    assert!(matches!(refused, Err(DrillError::Ticket(_))), "{refused:?}");
    assert_eq!(d.state(), &TicketState::Pending);
    // The approver then reads the notice, sees it, and rejects.
    let response = d
        .record_rejection(
            &alice(),
            &RuleId::parse(RULE).unwrap(),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(30)),
        )
        .unwrap();
    assert_eq!(response.outcome(), DrillOutcome::Rejected);
    assert_eq!(response.took(), Duration::from_secs(30));
}

#[test]
fn a_rejection_closes_the_drill_and_a_person_who_may_not_answer_does_not_count() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let mut d = drill(&world, 6, argument("amount_minor", "25"));
    let rule = RuleId::parse(RULE).unwrap();
    // The requester is not eligible for their own request, drill or not.
    let outsider = PersonId::parse("person:nobody").unwrap();
    assert!(matches!(
        d.record_rejection(&outsider, &rule, &world.registry, &exclusions, T0),
        Err(DrillError::Ticket(_))
    ));
    assert_eq!(d.state(), &TicketState::Pending);
    assert!(matches!(
        d.record_rejection(
            &alice(),
            &RuleId::parse("finance::other").unwrap(),
            &world.registry,
            &exclusions,
            T0
        ),
        Err(DrillError::UnknownRule)
    ));
    let response = d
        .record_rejection(&alice(), &rule, &world.registry, &exclusions, T0)
        .unwrap();
    assert_eq!(response.outcome(), DrillOutcome::Rejected);
    assert!(matches!(d.state(), TicketState::Denied { .. }));
}

#[test]
fn one_drill_cycle_ends_in_a_report_per_group() {
    // Ten drills, one for each answer, delivered to alice: the group's
    // answers go into the ledger. Alice alone is one responder, so the rate
    // is withheld, and the counts are not.
    let world = TestWorld::new();
    let key = entry_key();
    let exclusions = ExclusionContext::default();
    let mut ledger = DrillLedger::new();
    for id in 0..10u8 {
        let mut d = drill(&world, 100 + id, argument("amount_minor", "25"));
        let now = T0.plus(Duration::from_secs(10 + u64::from(id)));
        let response = if id < 2 {
            let code = key.code_for(d.h()).expose().to_owned();
            let verified = alice_signs(&world, &mut d, T0);
            d.record_false_accept(
                verified,
                Some(&code),
                Some(&key),
                &world.registry,
                &exclusions,
                now,
            )
        } else {
            d.record_rejection(
                &alice(),
                &RuleId::parse(RULE).unwrap(),
                &world.registry,
                &exclusions,
                now,
            )
        }
        .unwrap();
        ledger.record(&response).unwrap();
        assert_eq!(
            ledger.record(&response),
            Err(tatarus_approval::LedgerError::Counted)
        );
    }
    let report = ledger.report();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].group.as_str(), "finance-approvers");
    assert_eq!(
        (
            report[0].decided,
            report[0].false_accepts,
            report[0].rejected
        ),
        (10, 2, 8)
    );
    assert_eq!(report[0].rate, RateReport::Withheld);
}
