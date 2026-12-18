//! One person must not satisfy several holding rules of one ticket unless the ticket
//! opts out, and a challenge is only good for the rule it was issued for (CCA-033).
#![cfg(test)]

mod common;

use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, ChallengeId, CodeMode, EntryCodeKey,
    ExclusionContext, Ticket, TicketProgress, TicketState, verify_assertion,
};
use tatarus_core::{ActionClass, ActionClasses, Effect, Namespace, PersonId, RuleId, UnixMillis};
use tatarus_crypto::{Secret, SigningKey};

use crate::common::{T0, TestWorld, build_es256_assertion, group_hold, self_hold};

const UP_UV: u8 = 0x01 | 0x04;
const RULE_A: &str = "finance::grp-a";
const RULE_B: &str = "finance::grp-b";

fn entry_key() -> EntryCodeKey {
    let master = Secret::new(&[0x72; 32]);
    EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap()
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

fn two_rule_ticket(world: &TestWorld, counts: [ApproverCount; 2], distinct: bool) -> Ticket {
    let mut spec = world.default_spec(vec![
        group_hold(RULE_A, "finance-approvers", "finance-oncall", counts[0]),
        group_hold(RULE_B, "finance-approvers", "finance-oncall", counts[1]),
    ]);
    spec.distinct_person_across_rules = distinct;
    Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
}

/// Signs `challenge_id` as `who` (credential 0) claiming to satisfy `claimed_rule`, then records it.
fn sign_and_record(
    world: &TestWorld,
    ticket: &mut Ticket,
    who: &str,
    key: &SigningKey,
    challenge_id: ChallengeId,
    claimed_rule: &str,
    now: UnixMillis,
) -> Result<TicketProgress, ApprovalError> {
    let claimed = rule(claimed_rule);
    let entry = world
        .registry
        .approver_by_person(&PersonId::parse(who).unwrap())
        .unwrap();
    let cred = &entry.credentials[0];
    let built = build_es256_assertion(&world.rp, key, &challenge_id, ticket.h(), UP_UV, 1);
    let verified = verify_assertion(
        &world.rp,
        entry,
        cred,
        0,
        &Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &claimed,
        },
        &AssertionResponse {
            credential_id: cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();
    let ek = entry_key();
    let code = ek.code_for(ticket.h());
    ticket.record_assertion(
        verified,
        Some(code.expose()),
        Some(&ek),
        &world.registry,
        &ExclusionContext::default(),
        now,
    )
}

/// Issues a challenge for `for_rule`, signs it as `who`, and records it for `for_rule`.
fn approve(
    world: &TestWorld,
    ticket: &mut Ticket,
    who: &str,
    key: &SigningKey,
    for_rule: &str,
    now: UnixMillis,
) -> Result<TicketProgress, ApprovalError> {
    let (challenge_id, _) = ticket.issue_challenge(&rule(for_rule), now).unwrap();
    sign_and_record(
        world,
        ticket,
        who,
        key,
        challenge_id,
        for_rule,
        now.plus(Duration::from_secs(5)),
    )
}

#[test]
fn one_person_cannot_satisfy_two_rules_of_the_same_ticket() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);

    let first = approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        at(10),
    )
    .unwrap();
    assert_eq!(
        first,
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );

    // The same human, a second challenge, the other rule: refused, ticket stays Pending.
    let second = approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_B,
        at(30),
    );
    assert_eq!(second, Err(ApprovalError::DuplicateApproverAcrossRules));
    assert_eq!(ticket.state(), &TicketState::Pending);
    assert!(ticket.approvals_by_rule()[&rule(RULE_B)].is_empty());

    // A different person completes the second rule.
    assert_eq!(
        approve(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_B,
            at(60),
        )
        .unwrap(),
        TicketProgress::AllRulesApproved
    );
    assert_eq!(ticket.state(), &TicketState::Approved);
}

#[test]
fn cross_rule_duplicate_is_refused_whichever_rule_is_signed_first() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);
    approve(
        &world,
        &mut ticket,
        "person:bob",
        &world.keys.bob,
        RULE_B,
        at(10),
    )
    .unwrap();
    assert_eq!(
        approve(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_A,
            at(30),
        ),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );
}

#[test]
fn two_approver_rule_does_not_let_a_member_also_cover_the_other_rule() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::Two, ApproverCount::One], true);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        at(10),
    )
    .unwrap();
    approve(
        &world,
        &mut ticket,
        "person:bob",
        &world.keys.bob,
        RULE_A,
        at(30),
    )
    .unwrap();
    // Both on-duty people already approved rule A, so neither may also be rule B's approver.
    for (who, key) in [
        ("person:alice", &world.keys.alice_primary),
        ("person:bob", &world.keys.bob),
    ] {
        assert_eq!(
            approve(&world, &mut ticket, who, key, RULE_B, at(60)),
            Err(ApprovalError::DuplicateApproverAcrossRules)
        );
    }
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn same_rule_duplicate_keeps_its_own_error() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::Two, ApproverCount::One], true);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        at(10),
    )
    .unwrap();
    assert_eq!(
        approve(
            &world,
            &mut ticket,
            "person:alice",
            &world.keys.alice_primary,
            RULE_A,
            at(30),
        ),
        Err(ApprovalError::DuplicateApproverForRule)
    );
}

#[test]
fn opting_out_lets_one_person_cover_both_rules() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], false);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        at(10),
    )
    .unwrap();
    assert_eq!(
        approve(
            &world,
            &mut ticket,
            "person:alice",
            &world.keys.alice_primary,
            RULE_B,
            at(30),
        )
        .unwrap(),
        TicketProgress::AllRulesApproved
    );
}

#[test]
fn refused_cross_rule_duplicate_does_not_burn_the_challenge() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        at(10),
    )
    .unwrap();

    // Like the same-rule duplicate, the refusal happens before the challenge is consumed.
    let (challenge_id, _) = ticket.issue_challenge(&rule(RULE_B), at(30)).unwrap();
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "person:alice",
            &world.keys.alice_primary,
            challenge_id,
            RULE_B,
            at(35),
        ),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            challenge_id,
            RULE_B,
            at(40),
        )
        .unwrap(),
        TicketProgress::AllRulesApproved
    );
}

#[test]
fn challenge_issued_for_one_rule_is_refused_for_another() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);
    let (challenge_id, _) = ticket.issue_challenge(&rule(RULE_A), at(10)).unwrap();

    // Presented for rule B, signed by an eligible person: refused, and nothing recorded.
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            challenge_id,
            RULE_B,
            at(15),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
    assert!(ticket.approvals_by_rule()[&rule(RULE_B)].is_empty());
    assert_eq!(ticket.state(), &TicketState::Pending);

    // The refusal did not consume it: it still serves the rule it was issued for.
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            challenge_id,
            RULE_A,
            at(20),
        )
        .unwrap(),
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );
}

#[test]
fn challenge_for_an_unknown_rule_is_not_issued() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);
    assert_eq!(
        ticket
            .issue_challenge(&rule("finance::not-holding"), at(10))
            .unwrap_err(),
        ApprovalError::UnknownHoldingRule
    );
}

#[test]
fn one_user_may_still_satisfy_several_self_approval_rules() {
    // A `SelfUser` rule's only eligible approver is the user in `sub`; requiring a second
    // human across self rules would make such a ticket unsatisfiable.
    let world = TestWorld::new();
    let mut spec = world.default_spec(vec![
        self_hold(RULE_A, CodeMode::Compare),
        self_hold(RULE_B, CodeMode::Compare),
    ]);
    spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
    spec.effect = Effect::Additive;
    assert!(spec.distinct_person_across_rules);
    let mut ticket = Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap();
    for (rule_id, now) in [(RULE_A, 10), (RULE_B, 40)] {
        let (challenge_id, _) = ticket.issue_challenge(&rule(rule_id), at(now)).unwrap();
        let claimed = rule(rule_id);
        let entry = world
            .registry
            .approver_by_person(&PersonId::parse("person:requester").unwrap())
            .unwrap();
        let cred = &entry.credentials[0];
        let built = build_es256_assertion(
            &world.rp,
            &world.keys.requester,
            &challenge_id,
            ticket.h(),
            UP_UV,
            1,
        );
        let verified = verify_assertion(
            &world.rp,
            entry,
            cred,
            0,
            &Ceremony {
                challenge_id,
                h: ticket.h(),
                rule_id: &claimed,
            },
            &AssertionResponse {
                credential_id: cred.credential_id.as_str(),
                authenticator_data: &built.auth_data,
                client_data_json: &built.client_data_json,
                signature: &built.signature_der,
            },
        )
        .unwrap();
        ticket
            .record_assertion(
                verified,
                None,
                None,
                &world.registry,
                &ExclusionContext::default(),
                at(now + 5),
            )
            .unwrap();
    }
    assert_eq!(ticket.state(), &TicketState::Approved);
}

const RULE_C: &str = "finance::grp-c";

fn register_with(
    holds: Vec<tatarus_approval::HoldingRule>,
    distinct: bool,
) -> Result<Ticket, ApprovalError> {
    let world = TestWorld::new();
    let mut spec = world.default_spec(holds);
    spec.distinct_person_across_rules = distinct;
    Ticket::register(spec, &world.registry, &ExclusionContext::default())
}

#[test]
fn registration_refuses_rules_that_need_more_distinct_people_than_are_on_duty() {
    // Only `person:carol` is on duty in `audit-oncall`. Each rule alone is satisfiable,
    // but two one-approver rules over that rota need two people when people are distinct
    // across rules, so the ticket is refused when it is registered, where the operator can
    // act, rather than after Carol signs the first rule.
    let holds = || {
        vec![
            group_hold(RULE_A, "audit-leads", "audit-oncall", ApproverCount::One),
            group_hold(RULE_B, "audit-leads", "audit-oncall", ApproverCount::One),
        ]
    };
    assert_eq!(
        register_with(holds(), true).unwrap_err(),
        ApprovalError::ApproverUnavailable
    );
    // A ticket that lets one person cover both rules is still satisfiable by Carol alone.
    assert!(register_with(holds(), false).is_ok());
}

#[test]
fn registration_matches_people_to_rules_rather_than_counting_them() {
    // Three seats and many people on duty, but two of the seats can only be Carol's: a
    // count of the people across all rules would accept this ticket and leave it
    // unsatisfiable.
    let refused = register_with(
        vec![
            group_hold(RULE_A, "audit-leads", "audit-oncall", ApproverCount::One),
            group_hold(RULE_B, "audit-leads", "audit-oncall", ApproverCount::One),
            group_hold(
                RULE_C,
                "finance-approvers",
                "finance-oncall",
                ApproverCount::One,
            ),
        ],
        true,
    );
    assert_eq!(refused.unwrap_err(), ApprovalError::ApproverUnavailable);

    // Carol for the audit rule and two finance people for the two-approver rule: three
    // distinct people exist, whatever order the rules are listed in.
    for holds in [
        vec![
            group_hold(RULE_A, "audit-leads", "audit-oncall", ApproverCount::One),
            group_hold(
                RULE_B,
                "finance-approvers",
                "finance-oncall",
                ApproverCount::Two,
            ),
        ],
        vec![
            group_hold(
                RULE_B,
                "finance-approvers",
                "finance-oncall",
                ApproverCount::Two,
            ),
            group_hold(RULE_A, "audit-leads", "audit-oncall", ApproverCount::One),
        ],
    ] {
        assert!(register_with(holds, true).is_ok());
    }
}

#[test]
fn mixed_case_person_id_cannot_bypass_distinct_person_across_rules() {
    let world = TestWorld::new();
    let mut ticket = two_rule_ticket(&world, [ApproverCount::One; 2], true);

    let (ch_a, _) = ticket.issue_challenge(&rule(RULE_A), at(10)).unwrap();
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            ch_a,
            RULE_A,
            at(15),
        )
        .unwrap(),
        TicketProgress::StillPending {
            unsatisfied_rules: 1
        }
    );

    // Negative: Same human `person:bob` lookup/assertion under uppercase `"PERSON:BOB"` for
    // `RULE_B` must be refused with `DuplicateApproverAcrossRules` without consuming `ch_b`.
    let (ch_b, _) = ticket.issue_challenge(&rule(RULE_B), at(20)).unwrap();
    let mut bob_upper_entry = world
        .registry
        .approver_by_person(&PersonId::parse("PERSON:BOB").unwrap())
        .unwrap()
        .clone();
    bob_upper_entry.person = PersonId::parse("PERSON:BOB").unwrap();
    let cred = &bob_upper_entry.credentials[0];
    let claimed_b = rule(RULE_B);
    let built = build_es256_assertion(&world.rp, &world.keys.bob, &ch_b, ticket.h(), UP_UV, 2);
    let verified_upper = verify_assertion(
        &world.rp,
        &bob_upper_entry,
        cred,
        0,
        &Ceremony {
            challenge_id: ch_b,
            h: ticket.h(),
            rule_id: &claimed_b,
        },
        &AssertionResponse {
            credential_id: cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();
    assert_eq!(
        ticket.record_assertion(
            verified_upper,
            None,
            None,
            &world.registry,
            &ExclusionContext::default(),
            at(25),
        ),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );

    // Positive: Genuinely distinct human `person:alice` (looked up via uppercase `"PERSON:ALICE"`)
    // reuses the unconsumed `ch_b` and completes approval.
    assert_eq!(
        sign_and_record(
            &world,
            &mut ticket,
            "PERSON:ALICE",
            &world.keys.alice_primary,
            ch_b,
            RULE_B,
            at(30),
        )
        .unwrap(),
        TicketProgress::AllRulesApproved
    );
    assert_eq!(ticket.state(), &TicketState::Approved);
}
