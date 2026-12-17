//! Secure Payment Confirmation on a payment ticket (`APR-069`, `APR-077`,
//! `THR-088`): the browser's own confirmation is required where the ticket
//! binds it, recorded when it is given, and never asked for otherwise.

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
    BuiltAssertion, RP_ID, T0, TICKET_ID, TestWorld, group_hold_wire, sign_challenge,
    sign_payment_challenge,
};
use http::StatusCode;
use tatarus_approval::RelyingParty;
use tatarus_approval_verifier::enrol::EnrolPageModel;
use tatarus_approval_verifier::page::{
    ENROL_SCRIPT, SCRIPT, STYLE, content_security_policy, render_enrol_page, render_page,
};
use tatarus_approval_verifier::wire::{AssertionSubmission, Decision, PaymentIntake, PaymentWire};
use tatarus_approval_verifier::{
    AssertionOutcome, DeskError, DeskLimits, EnrolmentState, IntakeError, IntakeReceipt, LocalDesk,
    Notice, OutcomeKind, SPC_INSTRUMENT_ICON_PATH, StateWire, TicketDesk, TicketIntake,
};
use tatarus_core::{ManualClock, RuleId, TicketId};
use tatarus_crypto::{Secret, b64_encode, b64url_encode, sha256};

const RULE: &str = "finance::transfer_approval";
const INSTRUMENT: &str = "Treasury card ending 4242";

fn desk(world: &TestWorld, clock: &Arc<ManualClock>) -> LocalDesk {
    LocalDesk::new(
        world.registry_with(|_| {}),
        RelyingParty::new(common::ORIGIN, RP_ID).unwrap(),
        Secret::new(&[7; 32]),
        clock.clone(),
        DeskLimits::default(),
    )
}

fn ticket() -> TicketId {
    TicketId::parse(TICKET_ID).unwrap()
}

fn rule() -> RuleId {
    RuleId::parse(RULE).unwrap()
}

fn intake(world: &TestWorld, ticket_id: &str, destructive: bool) -> TicketIntake {
    world.intake(
        ticket_id,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            1,
        )],
        destructive,
    )
}

fn payment(world: &TestWorld) -> PaymentIntake {
    PaymentIntake {
        instrument: INSTRUMENT.to_owned(),
        credential_ids: vec![world.credential_of("person:alice")],
    }
}

fn submission(
    world: &TestWorld,
    challenge_id: String,
    built: &BuiltAssertion,
    code: &str,
    spc_used: bool,
) -> AssertionSubmission {
    AssertionSubmission {
        rule: RULE.to_owned(),
        decision: Decision::Approve,
        challenge_id,
        credential_id: world.credential_of("person:alice"),
        authenticator_data: b64url_encode(&built.auth_data),
        client_data_json: b64url_encode(&built.client_data_json),
        signature: b64url_encode(&built.signature_der),
        entry_code: Some(code.to_owned()),
        spc_used,
    }
}

/// How the page answers: through the browser's payment confirmation or with a
/// plain signature, and what it then reports as `spc_used`.
#[derive(Clone, Copy)]
struct Answer {
    through_browser: bool,
    spc_used: bool,
}

const CONFIRMED: Answer = Answer {
    through_browser: true,
    spc_used: true,
};
const PLAIN: Answer = Answer {
    through_browser: false,
    spc_used: false,
};
/// A plain signature handed over as if the browser had confirmed it.
const CLAIMED: Answer = Answer {
    through_browser: false,
    spc_used: true,
};

/// Alice signs the ticket's freshly issued challenge as `answer` says.
async fn decide(
    desk: &LocalDesk,
    clock: &ManualClock,
    world: &TestWorld,
    ticket_id: &TicketId,
    code: &str,
    answer: Answer,
    sign_count: u32,
) -> Result<AssertionOutcome, DeskError> {
    let page = desk.page(ticket_id).await.unwrap();
    let challenge = desk
        .challenge(ticket_id, &rule(), Decision::Approve)
        .await?;
    clock.advance(Duration::from_secs(4));
    let key = world.key_of("person:alice");
    let built = if answer.through_browser {
        let shown = page.payment.clone().unwrap_or_else(|| PaymentWire {
            payee: "acct_991".to_owned(),
            amount: "2500.00".to_owned(),
            currency: "USD".to_owned(),
            instrument: INSTRUMENT.to_owned(),
            instrument_icon: format!("{}{SPC_INSTRUMENT_ICON_PATH}", common::ORIGIN),
            credential_ids: Vec::new(),
        });
        sign_payment_challenge(
            desk.relying_party(),
            key,
            &challenge.challenge_id,
            &page.h,
            sign_count,
            &shown,
        )
    } else {
        sign_challenge(
            desk.relying_party(),
            key,
            &challenge.challenge_id,
            &page.h,
            sign_count,
        )
    };
    desk.submit(
        ticket_id,
        submission(world, challenge.challenge_id, &built, code, answer.spc_used),
    )
    .await
}

#[tokio::test]
async fn a_payment_ticket_is_confirmed_by_the_browser_and_recorded_as_such() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let (receipt, notices) = desk
        .intake_payment(intake(&world, TICKET_ID, true), payment(&world))
        .unwrap();
    assert!(!notices.is_empty());
    assert_eq!(desk.held(), 1);

    // The page carries what the browser's dialog will show, read back from
    // the signed payment data.
    let page = desk.page(&ticket()).await.unwrap();
    let shown = page.payment.clone().unwrap();
    assert_eq!(shown.payee, "acct_991");
    assert_eq!(shown.amount, "2500.00");
    assert_eq!(shown.currency, "USD");
    assert_eq!(shown.instrument, INSTRUMENT);
    assert_eq!(
        shown.instrument_icon,
        format!("{}{SPC_INSTRUMENT_ICON_PATH}", common::ORIGIN)
    );
    assert_eq!(
        shown.credential_ids,
        vec![world.credential_of("person:alice")]
    );
    assert_eq!(page.rp_id, RP_ID);
    let status = desk.status(&ticket()).unwrap();
    assert!(
        status.spc_used,
        "a payment ticket requires the confirmation"
    );
    assert_eq!(status.state, StateWire::Pending);

    let outcome = decide(
        &desk,
        &clock,
        &world,
        &ticket(),
        &receipt.notice.code,
        CONFIRMED,
        1,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert!(outcome.spc_used);
    assert_eq!(outcome.unsatisfied_rules, 0);
    let status = desk.status(&ticket()).unwrap();
    assert_eq!(status.state, StateWire::Approved);
    assert!(status.spc_used);
    assert_eq!(status.approvals[0].person, "person:alice");
}

#[tokio::test]
async fn payment_notices_and_browser_ids_require_eligible_payment_credentials() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    // Alice and Bob are on the finance rota. The instrument names Alice and
    // Carol, who is on the audit rota. Only Alice can confirm this ticket.
    let mut route = payment(&world);
    route
        .credential_ids
        .push(world.credential_of("person:carol"));
    let (receipt, notices) = desk
        .intake_payment(intake(&world, TICKET_ID, true), route)
        .unwrap();
    assert_eq!(receipt.recipients, ["person:alice"]);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].recipient.as_str(), "person:alice");
    let shown = desk.page(&ticket()).await.unwrap().payment.unwrap();
    assert_eq!(shown.credential_ids, [world.credential_of("person:alice")]);
}

#[test]
fn two_person_payment_needs_two_eligible_people_before_publication() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let two = || {
        world.intake(
            TICKET_ID,
            vec![group_hold_wire(
                RULE,
                "finance-approvers",
                "finance-oncall",
                2,
            )],
            true,
        )
    };
    let mut route = payment(&world);
    assert!(matches!(
        desk.intake_payment(two(), route.clone()),
        Err(IntakeError::NoRecipient(_))
    ));
    assert_eq!(desk.held(), 0);
    route.credential_ids.push(world.credential_of("person:bob"));
    let (receipt, _) = desk.intake_payment(two(), route).unwrap();
    assert_eq!(receipt.recipients, ["person:alice", "person:bob"]);
}

#[test]
fn payment_approvers_must_cover_distinct_group_rules() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let mut request = world.intake(
        TICKET_ID,
        vec![
            group_hold_wire(RULE, "finance-approvers", "finance-oncall", 1),
            group_hold_wire("finance::limit", "finance-approvers", "finance-oncall", 1),
        ],
        true,
    );
    request.distinct_person_across_rules = Some(true);
    assert!(matches!(
        desk.intake_payment(request.clone(), payment(&world)),
        Err(IntakeError::Refused(
            tatarus_approval::ApprovalError::ApproverUnavailable
        ))
    ));
    assert_eq!(desk.held(), 0);
    request.distinct_person_across_rules = Some(false);
    let (receipt, _) = desk.intake_payment(request, payment(&world)).unwrap();
    assert_eq!(receipt.recipients, ["person:alice"]);
}

#[tokio::test]
async fn a_plain_assertion_on_a_payment_ticket_is_refused_by_name() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let (receipt, _) = desk
        .intake_payment(intake(&world, TICKET_ID, true), payment(&world))
        .unwrap();
    let code = receipt.notice.code.as_str();

    // The desk still refuses a plain submission from an older page before
    // inspecting any signature (`APR-077`).
    let refused = decide(&desk, &clock, &world, &ticket(), code, PLAIN, 1)
        .await
        .unwrap_err();
    assert!(matches!(refused, DeskError::PaymentConfirmationRequired));
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "payment_confirmation_required");

    // A page that claims the confirmation but hands over a plain signature
    // is refused by the library: the client data is not `payment.get`.
    let refused = decide(&desk, &clock, &world, &ticket(), code, CLAIMED, 2)
        .await
        .unwrap_err();
    assert!(matches!(refused, DeskError::Assertion(_)));

    // A confirmation of other payment data than the ticket's is refused too.
    let page = desk.page(&ticket()).await.unwrap();
    let challenge = desk
        .challenge(&ticket(), &rule(), Decision::Approve)
        .await
        .unwrap();
    clock.advance(Duration::from_secs(4));
    let mut other = page.payment.clone().unwrap();
    other.amount = "25000.00".to_owned();
    let built = sign_payment_challenge(
        desk.relying_party(),
        world.key_of("person:alice"),
        &challenge.challenge_id,
        &page.h,
        3,
        &other,
    );
    let refused = desk
        .submit(
            &ticket(),
            submission(&world, challenge.challenge_id, &built, code, true),
        )
        .await
        .unwrap_err();
    assert!(matches!(refused, DeskError::Assertion(_)));

    let status = desk.status(&ticket()).unwrap();
    assert_eq!(status.state, StateWire::Pending);
    assert!(status.approvals.is_empty());

    // The right confirmation still approves afterwards.
    let outcome = decide(&desk, &clock, &world, &ticket(), code, CONFIRMED, 4)
        .await
        .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert!(outcome.spc_used);
}

#[tokio::test]
async fn a_plain_ticket_takes_a_plain_assertion_and_records_no_confirmation() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let (receipt, _) = desk.intake(intake(&world, TICKET_ID, true)).unwrap();
    let page = desk.page(&ticket()).await.unwrap();
    assert!(page.payment.is_none());
    assert!(!desk.status(&ticket()).unwrap().spc_used);

    let outcome = decide(
        &desk,
        &clock,
        &world,
        &ticket(),
        &receipt.notice.code,
        PLAIN,
        1,
    )
    .await
    .unwrap();
    assert_eq!(outcome.outcome, OutcomeKind::Approved);
    assert!(!outcome.spc_used);
    let status = desk.status(&ticket()).unwrap();
    assert_eq!(status.state, StateWire::Approved);
    assert!(!status.spc_used);

    // A plain ticket does not take the browser's payment confirmation either:
    // the library binds the ceremony at registration.
    let other = "apr-43434343-4343-4343-8343-434343434343";
    let (receipt, _) = desk.intake(intake(&world, other, true)).unwrap();
    let other = TicketId::parse(other).unwrap();
    let refused = decide(
        &desk,
        &clock,
        &world,
        &other,
        &receipt.notice.code,
        CONFIRMED,
        2,
    )
    .await
    .unwrap_err();
    assert!(matches!(refused, DeskError::Assertion(_)));
    assert_eq!(desk.status(&other).unwrap().state, StateWire::Pending);
}

#[tokio::test]
async fn the_payment_page_shows_the_payment_and_runs_the_script_the_policy_allows() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);
    let (receipt, _) = desk
        .intake_payment(intake(&world, TICKET_ID, true), payment(&world))
        .unwrap();
    let model = desk.page(&ticket()).await.unwrap();
    let html = render_page(&model);

    // The payment, for the script and for the eye.
    assert!(html.contains(r#" data-payee="acct_991""#));
    assert!(html.contains(r#" data-amount="2500.00""#));
    assert!(html.contains(r#" data-currency="USD""#));
    assert!(html.contains(&format!(r#" data-instrument="{INSTRUMENT}""#)));
    assert!(html.contains(&format!(
        r#" data-instrument-icon="{}{SPC_INSTRUMENT_ICON_PATH}""#,
        common::ORIGIN
    )));
    assert!(html.contains(&format!(
        r#" data-credential-ids="{}""#,
        world.credential_of("person:alice")
    )));
    assert!(html.contains("<h2>Payment</h2>"));
    assert!(html.contains("<dt>Payee</dt><dd><code>acct_991</code></dd>"));
    assert!(html.contains("2500.00 USD"));
    // Still entry mode, still no code on the page.
    assert!(html.contains(r#"id="entry-code""#));
    assert!(!html.contains(&receipt.notice.code));
    assert!(!html.contains("javascript:"));

    // One script, the one the policy hashes; it runs the browser's payment
    // confirmation only on a payment ticket.
    assert!(html.contains(&format!("<script>{SCRIPT}</script>")));
    assert_eq!(html.matches("<script>").count(), 1);
    let csp = content_security_policy();
    let script_hash = b64_encode(sha256(SCRIPT.as_bytes()).as_bytes());
    let enrol_hash = b64_encode(sha256(ENROL_SCRIPT.as_bytes()).as_bytes());
    let style_hash = b64_encode(sha256(STYLE.as_bytes()).as_bytes());
    assert!(csp.contains(&format!(
        "script-src 'sha256-{script_hash}' 'sha256-{enrol_hash}'"
    )));
    assert!(csp.contains(&format!("style-src 'sha256-{style_hash}'")));
    assert!(csp.contains("default-src 'none'"));
    assert!(SCRIPT.contains("supportedMethods:'secure-payment-confirmation'"));
    assert!(SCRIPT.contains("canMakePayment()"));
    assert!(SCRIPT.contains("navigator.credentials.get(options)"));
    assert!(SCRIPT.contains("spc_used:got.spc"));
    assert!(SCRIPT.contains("payment_confirmation_required"));
    // PaymentResponse only supplies a signature. Even an approved ticket
    // still needs a separate dispatch and cannot report payment success.
    assert!(SCRIPT.contains("response.complete('unknown')"));
    assert!(!SCRIPT.contains("response.complete('success')"));
    assert!(SCRIPT.contains("if(!payee){return plainAssertion(c);}"));
    assert_eq!(SCRIPT.matches("return plainAssertion(c)").count(), 1);

    // A plain ticket's page has no payment section and no payment data.
    let other = "apr-43434343-4343-4343-8343-434343434343";
    desk.intake(intake(&world, other, true)).unwrap();
    let plain = render_page(&desk.page(&TicketId::parse(other).unwrap()).await.unwrap());
    // The script reads the attribute by name, so the test looks for the
    // attribute itself.
    assert!(!plain.contains(r#" data-payee=""#));
    assert!(!plain.contains("<h2>Payment</h2>"));
    assert!(plain.contains(&format!("<script>{SCRIPT}</script>")));

    // The enrolment page runs the other hashed script, and nothing inline.
    let enrol = render_enrol_page(&EnrolPageModel {
        session: "s".repeat(43),
        rp_id: RP_ID.to_owned(),
        state: EnrolmentState::Open,
        person: "person:erin".to_owned(),
        expires_in_ms: 600_000,
    });
    assert!(enrol.contains(&format!("<script>{ENROL_SCRIPT}</script>")));
    assert_eq!(enrol.matches("<script>").count(), 1);
    assert!(enrol.contains(&format!(r#"data-session="{}""#, "s".repeat(43))));
    assert!(enrol.contains("<code>person:erin</code>"));
    assert!(enrol.contains("Session state: open"));
    for handler in ["onclick=", "onload=", "onerror=", "javascript:"] {
        assert!(!enrol.contains(handler), "no inline handlers: {handler}");
        assert!(!html.contains(handler), "no inline handlers: {handler}");
    }
    assert!(ENROL_SCRIPT.contains("navigator.credentials.create(options)"));
    assert!(ENROL_SCRIPT.contains("attestation:'none'"));
    assert!(ENROL_SCRIPT.contains("userVerification:'required'"));
    // The ordinary page omits allowCredentials and needs a discoverable key.
    assert!(ENROL_SCRIPT.contains("residentKey:'required'"));
    assert!(ENROL_SCRIPT.contains("requireResidentKey:true"));
}

#[test]
fn payment_intake_is_refused_when_the_route_does_not_fit() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);

    // A read-only status check is no financial transaction.
    assert!(matches!(
        desk.intake_payment(intake(&world, TICKET_ID, false), payment(&world)),
        Err(IntakeError::Refused(_))
    ));
    // A credential that does not parse, and one the Registry does not hold.
    assert!(matches!(
        desk.intake_payment(
            intake(&world, TICKET_ID, true),
            PaymentIntake {
                instrument: INSTRUMENT.to_owned(),
                credential_ids: vec!["!!".to_owned()],
            }
        ),
        Err(IntakeError::Malformed(_))
    ));
    assert!(matches!(
        desk.intake_payment(
            intake(&world, TICKET_ID, true),
            PaymentIntake {
                instrument: INSTRUMENT.to_owned(),
                credential_ids: vec![b64url_encode(&[9; 32])],
            }
        ),
        Err(IntakeError::Refused(_))
    ));
    // An instrument label the dialog cannot show.
    assert!(matches!(
        desk.intake_payment(
            intake(&world, TICKET_ID, true),
            PaymentIntake {
                instrument: String::new(),
                credential_ids: vec![world.credential_of("person:alice")],
            }
        ),
        Err(IntakeError::Refused(_))
    ));
    assert!(matches!(
        desk.intake_payment(
            intake(&world, TICKET_ID, true),
            PaymentIntake {
                instrument: "x".repeat(49),
                credential_ids: vec![world.credential_of("person:alice")],
            }
        ),
        Err(IntakeError::Refused(_))
    ));
    assert_eq!(desk.held(), 0);
}

/// A payment route for the instrument, listing the first credential of each
/// of `people`.
fn route_of(world: &TestWorld, people: &[&str]) -> PaymentIntake {
    PaymentIntake {
        instrument: INSTRUMENT.to_owned(),
        credential_ids: people
            .iter()
            .map(|person| world.credential_of(person))
            .collect(),
    }
}

fn two_approvers(world: &TestWorld, ticket_id: &str) -> TicketIntake {
    world.intake(
        ticket_id,
        vec![group_hold_wire(
            RULE,
            "finance-approvers",
            "finance-oncall",
            2,
        )],
        true,
    )
}

/// Asserts that intake refused the ticket for want of enough approvers.
fn assert_no_recipient(outcome: Result<(IntakeReceipt, Vec<Notice>), IntakeError>) {
    match outcome {
        Err(IntakeError::NoRecipient(_)) => {}
        Err(other) => panic!("refused for another reason: {other}"),
        Ok((receipt, _)) => panic!("taken in, and told {:?}", receipt.recipients),
    }
}

#[tokio::test]
async fn a_payment_route_that_cannot_reach_its_quorum_is_refused_at_intake() {
    let world = TestWorld::new();
    let clock = Arc::new(ManualClock::new(T0));
    let desk = desk(&world, &clock);

    // The rule needs two approvers. Four people are eligible and enrolled,
    // and the route names Alice's credential alone: Bob's assertion could
    // only fail as an unknown credential, and sixteen such failures void the
    // ticket, so the quorum is out of reach before any notice goes out.
    assert_no_recipient(desk.intake_payment(
        two_approvers(&world, TICKET_ID),
        route_of(&world, &["person:alice"]),
    ));
    // Two credentials of one person are still one approver.
    let mut both = route_of(&world, &["person:alice"]);
    both.credential_ids.push(b64url_encode(&[0x03; 16]));
    assert_no_recipient(desk.intake_payment(two_approvers(&world, TICKET_ID), both));
    // A route credential of someone who is not eligible for the rule does
    // not count: Carol is in another group.
    assert_no_recipient(desk.intake_payment(
        two_approvers(&world, TICKET_ID),
        route_of(&world, &["person:alice", "person:carol"]),
    ));
    // The same holds for one approver: a route that only Carol is on.
    assert_no_recipient(desk.intake_payment(
        intake(&world, TICKET_ID, true),
        route_of(&world, &["person:carol"]),
    ));
    assert_eq!(desk.held(), 0);

    // With two eligible approvers on the route the ticket is taken in, and
    // only they are told. A plain ticket for the same rule tells everyone
    // who is eligible and enrolled.
    let (receipt, notices) = desk
        .intake_payment(
            two_approvers(&world, TICKET_ID),
            route_of(&world, &["person:alice", "person:bob", "person:carol"]),
        )
        .unwrap();
    assert_eq!(receipt.recipients, vec!["person:alice", "person:bob"]);
    assert_eq!(notices.len(), 2);
    let other = "apr-43434343-4343-4343-8343-434343434343";
    let (plain, _) = desk.intake(two_approvers(&world, other)).unwrap();
    assert!(plain.recipients.len() > 2, "{:?}", plain.recipients);
    assert!(plain.recipients.contains(&"person:alice".to_owned()));
    assert!(plain.recipients.contains(&"person:bob".to_owned()));
    // The page lists the route's credentials that belong to the people the
    // ticket went to, which leaves out Carol's.
    let page = desk.page(&ticket()).await.unwrap();
    assert_eq!(page.payment.unwrap().credential_ids.len(), 2);
}
