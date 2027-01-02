//! The desk end to end: intake, page, challenge, assertion, with every way
//! the ceremony refuses.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    RP_ID, T0, TICKET_ID, TestWorld, group_hold_wire, self_hold_wire, sign_challenge, sign_decision,
};
use tatarus_approval::{ApprovalError, AssertionError, CHALLENGE_TTL, RelyingParty};
use tatarus_approval_verifier::wire::{AssertionSubmission, CodeModeWire, CodeWire, Decision};
use tatarus_approval_verifier::{
    DeskError, DeskLimits, LocalDesk, OutcomeKind, StateWire, TicketDesk,
};
use tatarus_core::{ManualClock, RuleId, ScopeName, TicketId};
use tatarus_crypto::Secret;

const RULE: &str = "finance::transfer_approval";

fn desk(world: &TestWorld, clock: &Arc<ManualClock>, limits: DeskLimits) -> LocalDesk {
    let registry = world.registry_with(|_| {});
    LocalDesk::new(
        registry,
        RelyingParty::new(common::ORIGIN, RP_ID).unwrap(),
        Secret::new(&[7; 32]),
        clock.clone(),
        limits,
    )
}

fn ticket() -> TicketId {
    TicketId::parse(TICKET_ID).unwrap()
}

fn rule() -> RuleId {
    RuleId::parse(RULE).unwrap()
}

/// Signs the freshly issued challenge for `person` and submits it.
async fn decide(
    desk: &LocalDesk,
    clock: &ManualClock,
    world: &TestWorld,
    person: &str,
    decision: Decision,
    entry_code: Option<&str>,
    sign_count: u32,
) -> Result<tatarus_approval_verifier::AssertionOutcome, DeskError> {
    let page = desk.page(&ticket()).await.unwrap();
    let challenge = desk.challenge(&ticket(), &rule(), decision).await?;
    assert_eq!(challenge.decision, decision);
    // The approver reads the page before deciding.
    clock.advance(Duration::from_secs(4));
    let built = sign_decision(
        decision.into(),
        desk.relying_party(),
        world.key_of(person),
        &challenge.challenge_id,
        &page.h,
        sign_count,
    );
    desk.submit(
        &ticket(),
        AssertionSubmission {
            rule: RULE.to_owned(),
            decision,
            challenge_id: challenge.challenge_id,
            credential_id: world.credential_of(person),
            authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
            client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
            signature: tatarus_crypto::b64url_encode(&built.signature_der),
            entry_code: entry_code.map(str::to_owned),
            spc_used: false,
        },
    )
    .await
}

#[tokio::test]
async fn a_destructive_call_is_approved_in_entry_mode_with_the_code_from_the_notice() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, notices) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    assert_eq!(receipt.code_mode, CodeModeWire::Entry);
    assert_eq!(receipt.notice.code.len(), 8);
    // Everyone on duty in the group, minus the requester, gets the notice.
    let recipients: Vec<&str> = notices
        .iter()
        .map(|notice| notice.recipient.as_str())
        .collect();
    assert!(recipients.contains(&"person:alice"));
    assert!(recipients.contains(&"person:bob"));
    assert!(!recipients.contains(&"person:requester"));
    assert!(!recipients.contains(&"person:carol"), "not in the group");

    // The page shows the request and an input box, never the code.
    let page = desk.page(&ticket()).await.unwrap();
    assert_eq!(page.state, StateWire::Pending);
    assert_eq!(page.tool, "transfer_funds");
    assert_eq!(page.code, CodeWire::Entry);
    let rendered = tatarus_approval_verifier::page::render_page(&page);
    assert!(!rendered.contains(&receipt.notice.code));
    assert!(rendered.contains("transfer_funds"));
    assert!(rendered.contains("acct_991"));
    assert_eq!(page.scopes, ["ledger:transfer"]);
    assert_eq!(receipt.notice.scopes, page.scopes);
    assert!(rendered.contains("<dt>Scopes</dt><dd><code>ledger:transfer</code></dd>"));
    assert_eq!(page.holds.len(), 1);
    assert_eq!(page.holds[0].required, 1);

    clock.advance(Duration::from_secs(5));
    let outcome = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert_eq!(
        desk.page(&ticket()).await.unwrap().state,
        StateWire::Approved
    );
    let status = desk.status(&ticket()).unwrap();
    assert_eq!(status.approvals.len(), 1);
    assert_eq!(status.approvals[0].person, "person:alice");
    assert!(!status.approvals[0].fast_decision);
    // The approved ticket can be handed to the Token Service.
    assert!(desk.take(&ticket()).is_some());
    assert!(matches!(
        desk.page(&ticket()).await,
        Err(DeskError::UnknownTicket)
    ));
}

#[tokio::test]
async fn the_signing_page_and_the_notice_show_the_bound_scope_set() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let mut intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    // Unsorted on intake. The bound set is the sorted set hashed into H.
    intake.subject.scopes = vec![
        ScopeName::parse("ledger:transfer").unwrap(),
        ScopeName::parse("ledger:read").unwrap(),
    ];
    let (receipt, notices) = desk.intake(intake).unwrap();
    let expected = ["ledger:read".to_owned(), "ledger:transfer".to_owned()];
    assert_eq!(receipt.notice.scopes, expected);
    assert!(
        notices
            .iter()
            .all(|notice| notice.notice.scopes == expected)
    );
    let page = desk.page(&ticket()).await.unwrap();
    assert_eq!(page.scopes, expected);
    let rendered = tatarus_approval_verifier::page::render_page(&page);
    assert!(
        rendered.contains(
            "<dt>Scopes</dt><dd><code>ledger:read</code> <code>ledger:transfer</code></dd>"
        )
    );
    let notice_json = serde_json::to_value(&receipt.notice).unwrap();
    assert_eq!(
        notice_json["scopes"],
        serde_json::json!(["ledger:read", "ledger:transfer"])
    );
    let mut dropped = notice_json;
    dropped.as_object_mut().unwrap().remove("scopes");
    assert!(
        serde_json::from_value::<tatarus_approval_verifier::wire::NoticeWire>(dropped).is_err(),
        "a notice without its scope set is not a notice"
    );
    let page_json = serde_json::to_value(&page).unwrap();
    assert_eq!(page_json["scopes"], serde_json::json!(expected));
    let again: tatarus_approval_verifier::PageModel =
        serde_json::from_value(page_json.clone()).unwrap();
    assert_eq!(again.scopes, expected);
    let mut page_dropped = page_json;
    page_dropped.as_object_mut().unwrap().remove("scopes");
    assert!(serde_json::from_value::<tatarus_approval_verifier::PageModel>(page_dropped).is_err());
}

#[tokio::test]
async fn a_wrong_entry_code_is_refused_and_three_of_them_void_the_ticket() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    desk.intake(world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();
    for attempt in 1..=3_u32 {
        let refused = decide(
            &desk,
            &clock,
            &world,
            "person:alice",
            Decision::Approve,
            Some("00000000"),
            attempt,
        )
        .await
        .unwrap_err();
        if attempt < 3 {
            assert!(matches!(
                refused,
                DeskError::Ticket(ApprovalError::EntryCodeInvalid)
            ));
        } else {
            assert!(matches!(refused, DeskError::Ticket(ApprovalError::Void(_))));
        }
    }
    assert_eq!(desk.page(&ticket()).await.unwrap().state, StateWire::Void);
    assert!(matches!(
        desk.challenge(&ticket(), &rule(), Decision::Approve).await,
        Err(DeskError::Ticket(ApprovalError::Void(_)))
    ));
}

#[tokio::test]
async fn a_read_only_self_approval_runs_in_compare_mode_and_the_page_shows_the_code() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, notices) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![self_hold_wire(RULE, CodeModeWire::Compare)],
            false,
        ))
        .unwrap();
    assert_eq!(receipt.code_mode, CodeModeWire::Compare);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].recipient.as_str(), "person:requester");
    let page = desk.page(&ticket()).await.unwrap();
    assert_eq!(
        page.code,
        CodeWire::Compare {
            code: receipt.notice.code.clone()
        }
    );
    clock.advance(Duration::from_secs(5));
    let outcome = decide(
        &desk,
        &clock,
        &world,
        "person:requester",
        Decision::Approve,
        None,
        1,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn a_challenge_is_single_use_and_dies_after_five_minutes() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                2,
            )],
            true,
        ))
        .unwrap();
    let page = desk.page(&ticket()).await.unwrap();

    // A challenge older than its TTL is refused, and so is a reuse.
    let stale = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(CHALLENGE_TTL + Duration::from_secs(1));
    let submit = |challenge_id: String, person: &str, count: u32| {
        let built = sign_challenge(
            desk.relying_party(),
            world.key_of(person),
            &challenge_id,
            &page.h,
            count,
        );
        AssertionSubmission {
            rule: RULE.to_owned(),
            decision: Decision::Approve,
            challenge_id,
            credential_id: world.credential_of(person),
            authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
            client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
            signature: tatarus_crypto::b64url_encode(&built.signature_der),
            entry_code: Some(receipt.notice.code.clone()),
            spc_used: false,
        }
    };
    let refused = desk
        .submit(&ticket(), submit(stale.challenge_id, "person:alice", 1))
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        DeskError::Ticket(ApprovalError::ChallengeInvalid)
    ));

    let fresh = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    let first = desk
        .submit(
            &ticket(),
            submit(fresh.challenge_id.clone(), "person:alice", 2),
        )
        .await
        .unwrap();
    assert_eq!(first.outcome, OutcomeKind::Recorded);
    assert_eq!(first.unsatisfied_rules, 1);
    // Bob reusing Alice's spent challenge is refused.
    let reused = desk
        .submit(&ticket(), submit(fresh.challenge_id, "person:bob", 1))
        .await
        .unwrap_err();
    assert!(matches!(
        reused,
        DeskError::Ticket(ApprovalError::ChallengeInvalid)
    ));
    // Alice again on a fresh challenge does not count twice.
    let again = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    let duplicate = desk
        .submit(&ticket(), submit(again.challenge_id, "person:alice", 3))
        .await
        .unwrap_err();
    assert!(matches!(
        duplicate,
        DeskError::Ticket(ApprovalError::DuplicateApproverForRule)
    ));
    // Bob on his own challenge completes the two-person rule.
    let bobs = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    let done = desk
        .submit(&ticket(), submit(bobs.challenge_id, "person:bob", 2))
        .await
        .unwrap();
    assert_eq!(done.outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn a_signature_is_accepted_until_its_challenge_is_five_minutes_old() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                2,
            )],
            true,
        ))
        .unwrap();
    let page = desk.page(&ticket()).await.unwrap();
    let submit = |challenge_id: String, person: &str, count: u32| {
        let built = sign_challenge(
            desk.relying_party(),
            world.key_of(person),
            &challenge_id,
            &page.h,
            count,
        );
        AssertionSubmission {
            rule: RULE.to_owned(),
            decision: Decision::Approve,
            challenge_id,
            credential_id: world.credential_of(person),
            authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
            client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
            signature: tatarus_crypto::b64url_encode(&built.signature_der),
            entry_code: Some(receipt.notice.code.clone()),
            spc_used: false,
        }
    };

    // Alice signs four minutes after her challenge was issued.
    let alices = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4 * 60));
    let first = desk
        .submit(&ticket(), submit(alices.challenge_id, "person:alice", 1))
        .await
        .unwrap();
    assert_eq!(first.outcome, OutcomeKind::Recorded);

    // Bob signs one second before his challenge turns five minutes old.
    let bobs = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(CHALLENGE_TTL - Duration::from_secs(1));
    let done = desk
        .submit(&ticket(), submit(bobs.challenge_id, "person:bob", 1))
        .await
        .unwrap();
    assert_eq!(done.outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn a_page_for_another_digest_shows_a_code_that_does_not_match_the_notice() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let other_id = "apr-43434343-4343-4343-8343-434343434343";

    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![self_hold_wire(RULE, CodeModeWire::Compare)],
            false,
        ))
        .unwrap();
    // A second call for the same rule with one argument changed, so its digest differs.
    let mut other = world.intake(
        other_id,
        vec![self_hold_wire(RULE, CodeModeWire::Compare)],
        false,
    );
    other.subject.arguments = serde_json::json!({
        "amount_minor": 250001,
        "currency": "USD",
        "destination": "acct_991",
        "idempotencyKey": "idem-001"
    });
    other.subject.ticket_nonce = "5b".repeat(32);
    let (other_receipt, _) = desk.intake(other).unwrap();

    let page = desk.page(&ticket()).await.unwrap();
    let other_page = desk
        .page(&TicketId::parse(other_id).unwrap())
        .await
        .unwrap();
    assert_ne!(page.h, other_page.h);
    // Each page shows the code of its own digest, and the notice of that call carries the same.
    assert_eq!(
        page.code,
        CodeWire::Compare {
            code: receipt.notice.code.clone()
        }
    );
    assert_eq!(
        other_page.code,
        CodeWire::Compare {
            code: other_receipt.notice.code.clone()
        }
    );
    // A page for one call beside the notice for the other shows two different codes.
    assert_ne!(receipt.notice.code, other_receipt.notice.code);
    assert_ne!(
        page.code,
        CodeWire::Compare {
            code: other_receipt.notice.code.clone()
        }
    );
}

#[tokio::test]
async fn an_assertion_from_another_origin_or_an_unknown_credential_is_refused_and_counted() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(
        &world,
        &clock,
        DeskLimits {
            max_refused_assertions: 3,
            ..DeskLimits::default()
        },
    );
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                1,
            )],
            true,
        ))
        .unwrap();
    let page = desk.page(&ticket()).await.unwrap();

    // Signed at a phishing origin.
    let phishing =
        RelyingParty::new("https://approve.evil.example", "approve.evil.example").unwrap();
    let challenge = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    let built = sign_challenge(
        &phishing,
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &page.h,
        1,
    );
    let submission = AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id: challenge.challenge_id.clone(),
        credential_id: world.credential_of("person:alice"),
        authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built.signature_der),
        entry_code: Some(receipt.notice.code.clone()),
        spc_used: false,
    };
    let refused = desk
        .submit(&ticket(), submission.clone())
        .await
        .unwrap_err();
    assert!(matches!(refused, DeskError::Assertion(_)));

    // A credential the Registry does not know is refused and is not counted:
    // anyone with the ticket link can send one, so it must not use up the
    // ticket's refusal budget. Many of them leave the ticket pending.
    let unknown = AssertionSubmission {
        credential_id: tatarus_crypto::b64url_encode(&[0xee; 16]),
        ..submission.clone()
    };
    for _ in 0..40 {
        let refused = desk.submit(&ticket(), unknown.clone()).await.unwrap_err();
        assert!(matches!(
            refused,
            DeskError::Assertion(AssertionError::UnknownCredential)
        ));
    }
    assert_eq!(
        desk.page(&ticket()).await.unwrap().state,
        StateWire::Pending,
        "unknown credentials must not void the ticket"
    );

    // A revoked approver's valid signature is refused too.
    let built = sign_challenge(
        desk.relying_party(),
        world.key_of("person:revoked-dave"),
        &challenge.challenge_id,
        &page.h,
        1,
    );
    let revoked = AssertionSubmission {
        credential_id: world.credential_of("person:revoked-dave"),
        authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built.signature_der),
        ..submission.clone()
    };
    // That is the second counted refusal; the third reaches the limit and the
    // ticket is void.
    let refused = desk.submit(&ticket(), revoked.clone()).await.unwrap_err();
    assert!(matches!(refused, DeskError::Assertion(_)));
    let refused = desk.submit(&ticket(), revoked).await.unwrap_err();
    assert!(matches!(refused, DeskError::Exhausted));
    assert_eq!(desk.page(&ticket()).await.unwrap().state, StateWire::Void);
    assert_eq!(refused.status(), http::StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_cloned_authenticator_whose_counter_does_not_advance_is_refused() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, _) = desk
        .intake(world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                2,
            )],
            true,
        ))
        .unwrap();
    let first = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        7,
    )
    .await
    .unwrap();
    assert_eq!(first.outcome, OutcomeKind::Recorded);
    // Alice's key again, with a counter that did not move: refused as cloned
    // before the ticket even looks at who she is.
    let cloned = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        7,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        cloned,
        DeskError::Assertion(AssertionError::ClonedAuthenticator)
    ));
}

#[tokio::test]
async fn an_eligible_approver_can_deny_and_the_ticket_ends() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    desk.intake(world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();
    // The requester is not eligible to deny their own request's group rule.
    let not_eligible = decide(
        &desk,
        &clock,
        &world,
        "person:requester",
        Decision::Deny,
        None,
        1,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        not_eligible,
        DeskError::Ticket(ApprovalError::NotEligible(_))
    ));
    let denied = decide(&desk, &clock, &world, "person:bob", Decision::Deny, None, 1)
        .await
        .unwrap();
    assert_eq!(denied.outcome, OutcomeKind::Denied);
    assert_eq!(desk.page(&ticket()).await.unwrap().state, StateWire::Denied);
    assert!(matches!(
        desk.challenge(&ticket(), &rule(), Decision::Approve).await,
        Err(DeskError::Ticket(ApprovalError::Denied))
    ));
}

#[tokio::test]
async fn intake_refuses_duplicates_malformed_documents_and_a_full_desk() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(
        &world,
        &clock,
        DeskLimits {
            max_tickets: 1,
            ..DeskLimits::default()
        },
    );
    let intake = world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    );
    desk.intake(intake.clone()).unwrap();
    assert!(matches!(
        desk.intake(intake.clone()),
        Err(tatarus_approval_verifier::IntakeError::Duplicate)
    ));
    let other = "apr-43434343-4343-4343-8343-434343434343";
    let mut second = intake.clone();
    second.ticket_id = other.to_owned();
    assert!(matches!(
        desk.intake(second.clone()),
        Err(tatarus_approval_verifier::IntakeError::Full)
    ));
    // Once the first ticket ends, the desk makes room.
    assert!(desk.take(&ticket()).is_some());
    desk.intake(second).unwrap();

    let mut bad = intake.clone();
    bad.ticket_id = "apr-44444444-4444-4444-8444-444444444444".to_owned();
    bad.holds[0].approver_count = 3;
    assert!(matches!(
        desk.intake(bad),
        Err(tatarus_approval_verifier::IntakeError::Malformed(_))
    ));
    let mut no_object = intake.clone();
    no_object.ticket_id = "apr-44444444-4444-4444-8444-444444444444".to_owned();
    no_object.subject.arguments = serde_json::json!([1, 2]);
    assert!(matches!(
        desk.intake(no_object),
        Err(tatarus_approval_verifier::IntakeError::Malformed(_))
    ));
    // A workload sub cannot self-approve: the library refuses.
    assert!(desk.take(&TicketId::parse(other).unwrap()).is_some());
    let mut workload = world.intake(
        "apr-44444444-4444-4444-8444-444444444444",
        vec![self_hold_wire(RULE, CodeModeWire::Compare)],
        false,
    );
    workload.subject.sub = tatarus_core::Subject::Service(
        tatarus_core::SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap(),
    );
    // Either the library refuses it or nobody can be notified; both are
    // refusals, and no ticket is held.
    assert!(matches!(
        desk.intake(workload),
        Err(tatarus_approval_verifier::IntakeError::Refused(_)
            | tatarus_approval_verifier::IntakeError::NoRecipient(_))
    ));
    assert_eq!(desk.held(), 0);
}

#[tokio::test]
async fn an_expired_ticket_is_shown_as_expired_and_signs_nothing() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    desk.intake(world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();
    clock.advance(tatarus_approval::SINGLE_APPROVER_TTL + Duration::from_secs(1));
    assert_eq!(
        desk.page(&ticket()).await.unwrap().state,
        StateWire::Expired
    );
    assert!(matches!(
        desk.challenge(&ticket(), &rule(), Decision::Approve).await,
        Err(DeskError::Ticket(ApprovalError::Expired))
    ));
    let rendered =
        tatarus_approval_verifier::page::render_page(&desk.page(&ticket()).await.unwrap());
    assert!(!rendered.contains("data-decision=\"approve\""));
}

#[tokio::test]
async fn malformed_submissions_are_refused_before_anything_is_looked_up() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    desk.intake(world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    ))
    .unwrap();
    let base = AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id: tatarus_crypto::b64url_encode(&[1; 32]),
        credential_id: world.credential_of("person:alice"),
        authenticator_data: tatarus_crypto::b64url_encode(&[0; 37]),
        client_data_json: tatarus_crypto::b64url_encode(b"{}"),
        signature: tatarus_crypto::b64url_encode(&[0; 64]),
        entry_code: None,
        spc_used: false,
    };
    let cases = [
        AssertionSubmission {
            rule: "not a rule!".to_owned(),
            ..base.clone()
        },
        AssertionSubmission {
            challenge_id: "***".to_owned(),
            ..base.clone()
        },
        AssertionSubmission {
            challenge_id: tatarus_crypto::b64url_encode(&[1; 16]),
            ..base.clone()
        },
        AssertionSubmission {
            authenticator_data: "A".repeat(9_000),
            ..base.clone()
        },
        AssertionSubmission {
            entry_code: Some("x".repeat(40)),
            ..base.clone()
        },
    ];
    for case in cases {
        let refused = desk.submit(&ticket(), case).await.unwrap_err();
        assert!(matches!(refused, DeskError::Malformed(_)), "{refused}");
    }
    // Nothing above counted as a refused assertion.
    let page = desk.page(&ticket()).await.unwrap();
    assert_eq!(page.state, StateWire::Pending);
}

fn finance_ticket(world: &TestWorld) -> tatarus_approval_verifier::TicketIntake {
    world.intake(
        TICKET_ID,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        true,
    )
}

#[tokio::test]
async fn notices_exclude_actor_owners_and_linked_subjects() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let mut intake = finance_ticket(&world);
    intake
        .exclusions
        .linked_subjects
        .push(world.linked_user_handle.as_str().to_owned());
    intake.exclusions.linked_actor_chains.push(
        tatarus_core::SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap(),
    );
    intake.min_read_ms = Some(5_000);
    let (_, notices) = desk.intake(intake).unwrap();
    let recipients: Vec<_> = notices.iter().map(|n| n.recipient.as_str()).collect();
    assert_eq!(recipients, ["person:alice", "person:bob"]);
    assert_eq!(desk.page(&ticket()).await.unwrap().min_read_ms, 5_000);
}

/// The decision is in the bytes the authenticator signs. Anything between the
/// approver's browser and the desk that rewrites the `decision` field of a
/// submission gets a refusal, not the other decision.
#[tokio::test]
async fn a_signature_made_for_one_decision_is_never_taken_as_the_other() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let (receipt, _) = desk.intake(finance_ticket(&world)).unwrap();
    let submission = |challenge_id: String, signed: Decision, claimed: Decision| {
        let built = sign_decision(
            signed.into(),
            desk.relying_party(),
            world.key_of("person:alice"),
            &challenge_id,
            &receipt.h,
            1,
        );
        AssertionSubmission {
            rule: RULE.to_owned(),
            decision: claimed,
            challenge_id,
            credential_id: world.credential_of("person:alice"),
            authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
            client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
            signature: tatarus_crypto::b64url_encode(&built.signature_der),
            entry_code: Some(receipt.notice.code.clone()),
            spc_used: false,
        }
    };
    let still_pending = || {
        let status = desk.status(&ticket()).unwrap();
        assert_eq!(status.state, StateWire::Pending);
        assert!(status.approvals.is_empty(), "{:?}", status.approvals);
    };

    // The approver chose to deny and signed the denial challenge. The
    // submission is rewritten to say "approve".
    let to_deny = desk
        .challenge(&ticket(), &rule(), Decision::Deny)
        .await
        .unwrap();
    assert_eq!(to_deny.decision, Decision::Deny);
    clock.advance(Duration::from_secs(4));
    let flipped = submission(
        to_deny.challenge_id.clone(),
        Decision::Deny,
        Decision::Approve,
    );
    assert!(matches!(
        desk.submit(&ticket(), flipped).await,
        Err(DeskError::Assertion(AssertionError::ChallengeMismatch))
    ));
    still_pending();

    // An approval-shaped signature over a challenge ID that was issued to
    // deny is refused as well: the desk remembers what each challenge is for.
    let forged = submission(to_deny.challenge_id, Decision::Approve, Decision::Approve);
    assert!(matches!(
        desk.submit(&ticket(), forged).await,
        Err(DeskError::Ticket(ApprovalError::ChallengeInvalid))
    ));
    still_pending();

    // The other way round: a signature made to approve does not deny.
    let to_approve = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    assert_ne!(to_approve.challenge, to_deny.challenge);
    let flipped = submission(
        to_approve.challenge_id.clone(),
        Decision::Approve,
        Decision::Deny,
    );
    assert!(matches!(
        desk.submit(&ticket(), flipped).await,
        Err(DeskError::Assertion(AssertionError::ChallengeMismatch))
    ));
    still_pending();

    // The untampered submission still does what the approver signed for.
    let honest = submission(
        to_approve.challenge_id,
        Decision::Approve,
        Decision::Approve,
    );
    assert_eq!(
        desk.submit(&ticket(), honest).await.unwrap().outcome,
        OutcomeKind::Approved
    );
}

#[tokio::test]
async fn denial_requires_a_live_unused_challenge_for_the_same_rule() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let mut intake = finance_ticket(&world);
    intake.holds[0].approver_count = 2;
    intake.subject.expires_at = T0.plus(tatarus_approval::TWO_APPROVER_TTL);
    let (receipt, _) = desk.intake(intake).unwrap();
    let submit = |challenge_id: String, decision: Decision, count| {
        let built = sign_decision(
            decision.into(),
            desk.relying_party(),
            world.key_of("person:alice"),
            &challenge_id,
            &receipt.h,
            count,
        );
        AssertionSubmission {
            rule: RULE.to_owned(),
            decision,
            challenge_id,
            credential_id: world.credential_of("person:alice"),
            authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
            client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
            signature: tatarus_crypto::b64url_encode(&built.signature_der),
            entry_code: Some(receipt.notice.code.clone()),
            spc_used: false,
        }
    };
    let stale = desk
        .challenge(&ticket(), &rule(), Decision::Deny)
        .await
        .unwrap();
    clock.advance(CHALLENGE_TTL);
    for id in [stale.challenge_id, tatarus_crypto::b64url_encode(&[7; 32])] {
        assert!(matches!(
            desk.submit(&ticket(), submit(id, Decision::Deny, 1)).await,
            Err(DeskError::Ticket(ApprovalError::ChallengeInvalid))
        ));
        assert_eq!(desk.status(&ticket()).unwrap().state, StateWire::Pending);
    }
    let fresh = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap()
        .challenge_id;
    let outcome = desk
        .submit(&ticket(), submit(fresh.clone(), Decision::Approve, 1))
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Recorded);
    assert!(matches!(
        desk.submit(&ticket(), submit(fresh, Decision::Deny, 2))
            .await,
        Err(DeskError::Ticket(ApprovalError::ChallengeInvalid))
    ));
    assert_eq!(desk.status(&ticket()).unwrap().state, StateWire::Pending);
}

#[tokio::test]
async fn the_authenticator_counter_survives_ticket_removal_and_registry_refresh() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());
    let mut intake = finance_ticket(&world);
    desk.intake(intake.clone()).unwrap();
    decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Deny,
        None,
        8,
    )
    .await
    .unwrap();
    assert!(desk.take(&ticket()).is_some());
    desk.replace_registry(world.registry_with(|_| {}));
    intake.subject.ticket_nonce = "a7".repeat(32);
    let (receipt, _) = desk.intake(intake).unwrap();
    let approve = |count| {
        decide(
            &desk,
            &clock,
            &world,
            "person:alice",
            Decision::Approve,
            Some(&receipt.notice.code),
            count,
        )
    };
    assert!(matches!(
        approve(8).await,
        Err(DeskError::Assertion(AssertionError::ClonedAuthenticator))
    ));
    assert!(desk.status(&ticket()).unwrap().approvals.is_empty());
    assert_eq!(approve(9).await.unwrap().outcome, OutcomeKind::Approved);
}

#[tokio::test]
async fn approved_tickets_expire_and_release_capacity() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(
        &world,
        &clock,
        DeskLimits {
            max_tickets: 1,
            ..DeskLimits::default()
        },
    );
    let mut intake = finance_ticket(&world);
    let (receipt, _) = desk.intake(intake.clone()).unwrap();
    let outcome = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    clock.advance(tatarus_approval::SINGLE_APPROVER_TTL);
    assert_eq!(desk.status(&ticket()).unwrap().state, StateWire::Expired);
    assert_eq!(
        desk.page(&ticket()).await.unwrap().state,
        StateWire::Expired
    );
    intake.ticket_id = "apr-43434343-4343-4343-8343-434343434343".to_owned();
    intake.created_at = tatarus_core::Clock::now(clock.as_ref());
    intake.subject.expires_at = intake
        .created_at
        .plus(tatarus_approval::SINGLE_APPROVER_TTL);
    desk.intake(intake).unwrap();
    assert!(desk.status(&ticket()).is_none());
}

#[test]
fn intake_requires_a_dedicated_relying_party_and_a_live_ticket() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let shared = LocalDesk::new(
        world.registry_with(|_| {}),
        RelyingParty::new(common::ORIGIN, "eval.example").unwrap(),
        Secret::new(&[7; 32]),
        clock.clone(),
        DeskLimits::default(),
    );
    assert!(shared.intake(finance_ticket(&world)).is_err());
    assert_eq!(shared.held(), 0);

    let desk = desk(&world, &clock, DeskLimits::default());
    let mut future = finance_ticket(&world);
    future.created_at = T0.plus(Duration::from_secs(1));
    future.subject.expires_at = future
        .created_at
        .plus(tatarus_approval::SINGLE_APPROVER_TTL);
    assert!(desk.intake(future).is_err());
    clock.advance(tatarus_approval::SINGLE_APPROVER_TTL);
    assert!(desk.intake(finance_ticket(&world)).is_err());
    assert_eq!(desk.held(), 0);
}

#[tokio::test]
async fn duplicate_approver_rejection_does_not_burn_sign_count() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock, DeskLimits::default());

    let mut intake = world.intake(
        TICKET_ID,
        vec![
            group_hold_wire(RULE, "finance-approvers", "finance-oncall", 2),
            group_hold_wire("sec::peer-review", "finance-approvers", "finance-oncall", 1),
        ],
        true,
    );
    let (receipt, _) = desk.intake(intake.clone()).unwrap();

    // Alice approves RULE cleanly at sign_count = 10.
    let first = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        10,
    )
    .await
    .unwrap();
    assert_eq!(first.outcome, OutcomeKind::Recorded);

    // Same rule duplicate (sign_count = 11) and cross-rule duplicate (sign_count = 12)
    // must be refused WITHOUT advancing Alice's stored sign_count beyond 10.
    let err_same_rule = decide(
        &desk,
        &clock,
        &world,
        "person:alice",
        Decision::Approve,
        Some(&receipt.notice.code),
        11,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_same_rule,
        DeskError::Ticket(tatarus_approval::ApprovalError::DuplicateApproverForRule)
    ));

    let page1 = desk.page(&ticket()).await.unwrap();
    let chal = desk
        .challenge(
            &ticket(),
            &RuleId::parse("sec::peer-review").unwrap(),
            Decision::Approve,
        )
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let built1 = sign_decision(
        Decision::Approve.into(),
        desk.relying_party(),
        world.key_of("person:alice"),
        &chal.challenge_id,
        &page1.h,
        12,
    );
    let sub = AssertionSubmission {
        rule: "sec::peer-review".to_owned(),
        decision: Decision::Approve,
        challenge_id: chal.challenge_id,
        credential_id: world.credential_of("person:alice"),
        authenticator_data: tatarus_crypto::b64url_encode(&built1.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built1.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built1.signature_der),
        entry_code: Some(receipt.notice.code.clone()),
        spc_used: false,
    };
    let err_cross_rule = desk.submit(&ticket(), sub).await.unwrap_err();
    assert!(matches!(
        err_cross_rule,
        DeskError::Ticket(tatarus_approval::ApprovalError::DuplicateApproverAcrossRules)
    ));

    // A second ticket using sign_count = 11 succeeds because rejected duplicate
    // attempts at 11 and 12 did not burn the counter.
    intake.ticket_id = "apr-45454545-4545-4545-8545-454545454545".to_owned();
    intake.subject.ticket_nonce = "b8".repeat(32);
    let (receipt2, _) = desk.intake(intake).unwrap();
    let tid2 = TicketId::parse("apr-45454545-4545-4545-8545-454545454545").unwrap();
    let page2 = desk.page(&tid2).await.unwrap();
    let chal2 = desk
        .challenge(&tid2, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let built2 = sign_decision(
        Decision::Approve.into(),
        desk.relying_party(),
        world.key_of("person:alice"),
        &chal2.challenge_id,
        &page2.h,
        11,
    );
    let sub2 = AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id: chal2.challenge_id,
        credential_id: world.credential_of("person:alice"),
        authenticator_data: tatarus_crypto::b64url_encode(&built2.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built2.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built2.signature_der),
        entry_code: Some(receipt2.notice.code),
        spc_used: false,
    };
    assert_eq!(
        desk.submit(&tid2, sub2).await.unwrap().outcome,
        OutcomeKind::Recorded
    );
}

#[tokio::test]
async fn cross_midnight_entry_code_honours_grace_window_and_rotates_after_grace() {
    let world = TestWorld::new();
    // T0 = 1_800_000_000_000 is 08:00:00 UTC on day 20833.
    // Advance to 23:55:00 UTC on day 20833 (5 minutes before UTC midnight).
    let pre_midnight = T0.plus(Duration::from_secs(15 * 3600 + 55 * 60));
    let clock = Arc::new(ManualClock::new(pre_midnight));
    let desk = desk(
        &world,
        &clock,
        DeskLimits {
            cross_midnight_grace: Duration::from_secs(10 * 60),
            ..DeskLimits::default()
        },
    );

    let make_audit_intake = |id: &str, nonce_byte: &str| {
        let mut intake = world.intake(
            id,
            vec![group_hold_wire(RULE, "audit-leads", "audit-oncall", 1)],
            true,
        );
        intake.created_at = pre_midnight;
        intake.async_ttl_ms = Some(60 * 60 * 1000);
        intake.subject.expires_at = pre_midnight.plus(Duration::from_secs(60 * 60));
        intake.subject.ticket_nonce = nonce_byte.repeat(32);
        intake
    };

    // Ticket 1 & Ticket 2 are both created at 23:55:00 UTC (day 20833).
    let (receipt_in_grace, _) = desk.intake(make_audit_intake(TICKET_ID, "a1")).unwrap();
    let late_id_str = "apr-46464646-4646-4646-8646-464646464646";
    let (receipt_after_grace, _) = desk.intake(make_audit_intake(late_id_str, "b2")).unwrap();

    // Advance 8 minutes -> 00:03:00 UTC on day 20834 (inside 10m grace window).
    clock.advance(Duration::from_secs(8 * 60));
    let approved = decide(
        &desk,
        &clock,
        &world,
        "person:carol",
        Decision::Approve,
        Some(&receipt_in_grace.notice.code),
        1,
    )
    .await
    .unwrap();
    assert_eq!(approved.outcome, OutcomeKind::Approved);

    // Advance another 10 minutes -> 00:13:04 UTC on day 20834 (past 10m grace window).
    // The pre-midnight day-20833 entry code must now be rejected by daily rotation.
    clock.advance(Duration::from_secs(10 * 60));
    let late_id = TicketId::parse(late_id_str).unwrap();
    let page = desk.page(&late_id).await.unwrap();
    let chal = desk
        .challenge(&late_id, &RuleId::parse(RULE).unwrap(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let built = sign_decision(
        Decision::Approve.into(),
        desk.relying_party(),
        world.key_of("person:carol"),
        &chal.challenge_id,
        &page.h,
        2,
    );
    let stale_sub = AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id: chal.challenge_id,
        credential_id: world.credential_of("person:carol"),
        authenticator_data: tatarus_crypto::b64url_encode(&built.auth_data),
        client_data_json: tatarus_crypto::b64url_encode(&built.client_data_json),
        signature: tatarus_crypto::b64url_encode(&built.signature_der),
        entry_code: Some(receipt_after_grace.notice.code),
        spc_used: false,
    };
    let err = desk.submit(&late_id, stale_sub).await.unwrap_err();
    assert!(
        matches!(
            err,
            DeskError::Ticket(tatarus_approval::ApprovalError::EntryCodeInvalid)
        ),
        "rotated-out previous-day entry code must be rejected after grace window: {err:?}"
    );
}
