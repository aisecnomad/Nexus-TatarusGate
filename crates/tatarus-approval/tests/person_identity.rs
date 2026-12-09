//! One person is one person under every spelling of their identifier (EM-03b, ledger T-022b).
//!
//! The Registry indexes approvers by the exact `PersonId`, so it can enrol `person:alice`
//! and `person:Alice` side by side, each with its own credential and user handle. The
//! ticket must count the two as one human: one approval per rule, one rule per ticket when
//! people must be distinct across rules, and every exclusion that names one spelling
//! applies to the other.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, CodeMode, EntryCodeKey,
    ExclusionContext, HoldingRule, Ticket, TicketProgress, TicketState, VoidReason,
    check_on_duty_availability, verify_assertion,
};
use tatarus_core::{
    ActionClass, ActionClasses, Effect, GroupName, Namespace, OperationId, PersonId, RuleId,
    SpiffeId, UnixMillis, UserHandle,
};
use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey, b64url_encode};
use tatarus_registry::{
    ApproverEntry, Credential, CredentialId, Registry, RegistryFile, RotaSchedule, Shift,
};

use crate::common::{HOUR, RP_ID, T0, TestWorld, build_es256_assertion, group_hold, self_hold};

const UP_UV: u8 = 0x01 | 0x04;
const RULE_A: &str = "finance::grp-a";
const RULE_B: &str = "finance::grp-b";

fn entry_key() -> EntryCodeKey {
    let master = Secret::new(&[0x5b; 32]);
    EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap()
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

fn person(id: &str) -> PersonId {
    PersonId::parse(id).unwrap()
}

fn new_key() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

/// Enrols `id` as one more approver with its own key, credential and user handle (the
/// Registry refuses a shared one), in `group`, and on duty on `rota` around `T0`.
fn enrol(
    file: &mut RegistryFile,
    id: &str,
    seed: u8,
    key: &SigningKey,
    revoked: bool,
    group: &str,
    rota: &str,
) {
    file.approvers.push(ApproverEntry {
        person: person(id),
        user: Some(UserHandle::from_bytes([seed; 8])),
        credentials: vec![Credential {
            credential_id: CredentialId::parse(&b64url_encode(&[seed; 16])).unwrap(),
            public_key: key.public_key(),
            rp_id: RP_ID.to_owned(),
            enrolled_at: T0,
        }],
        revoked,
    });
    let group = GroupName::parse(group).unwrap();
    file.groups
        .iter_mut()
        .find(|g| g.name == group)
        .unwrap()
        .members
        .push(person(id));
    let rota = GroupName::parse(rota).unwrap();
    match &mut file
        .rotas
        .iter_mut()
        .find(|r| r.name == rota)
        .unwrap()
        .schedule
    {
        RotaSchedule::AlwaysOn(people) => people.push(person(id)),
        RotaSchedule::Shifts(shifts) => shifts.push(Shift {
            person: person(id),
            from: T0.minus(HOUR),
            until: T0.plus(HOUR.saturating_mul(12)),
        }),
    }
}

fn finance_hold(rule_id: &str, count: ApproverCount) -> HoldingRule {
    group_hold(rule_id, "finance-approvers", "finance-oncall", count)
}

fn register(
    world: &TestWorld,
    registry: &Registry,
    holds: Vec<HoldingRule>,
    exclusions: &ExclusionContext,
    distinct: bool,
) -> Result<Ticket, ApprovalError> {
    let mut spec = world.default_spec(holds);
    spec.distinct_person_across_rules = distinct;
    Ticket::register(spec, registry, exclusions)
}

/// Issues a challenge for `for_rule`, signs it as `who` with `key`, and records it, all
/// against `registry`.
#[expect(
    clippy::too_many_arguments,
    reason = "Each argument is one party to the ceremony; a struct would only rename them."
)]
fn approve(
    world: &TestWorld,
    registry: &Registry,
    ticket: &mut Ticket,
    who: &str,
    key: &SigningKey,
    for_rule: &str,
    exclusions: &ExclusionContext,
    now: UnixMillis,
) -> Result<TicketProgress, ApprovalError> {
    let claimed = rule(for_rule);
    let (challenge_id, _) = ticket.issue_challenge(&claimed, now).unwrap();
    let entry = registry.approver_by_person(&person(who)).unwrap();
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
        registry,
        exclusions,
        now.plus(Duration::from_secs(5)),
    )
}

fn not_eligible(result: Result<TicketProgress, ApprovalError>, why: &'static str) {
    assert_eq!(result, Err(ApprovalError::NotEligible(why)));
}

#[test]
fn a_case_variant_of_one_person_cannot_satisfy_two_rules() {
    let world = TestWorld::new();
    let alice_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Alice",
            0xa1,
            &alice_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let holds = || {
        vec![
            finance_hold(RULE_A, ApproverCount::One),
            finance_hold(RULE_B, ApproverCount::One),
        ]
    };

    // Whichever spelling signs first, the other spelling is the same person.
    for (first, first_key, second, second_key) in [
        (
            "person:alice",
            &world.keys.alice_primary,
            "person:Alice",
            &alice_upper,
        ),
        (
            "person:Alice",
            &alice_upper,
            "person:alice",
            &world.keys.alice_primary,
        ),
    ] {
        let mut ticket = register(&world, &registry, holds(), &none, true).unwrap();
        assert_eq!(
            approve(
                &world,
                &registry,
                &mut ticket,
                first,
                first_key,
                RULE_A,
                &none,
                at(10)
            ),
            Ok(TicketProgress::StillPending {
                unsatisfied_rules: 1
            })
        );
        assert_eq!(
            approve(
                &world,
                &registry,
                &mut ticket,
                second,
                second_key,
                RULE_B,
                &none,
                at(30)
            ),
            Err(ApprovalError::DuplicateApproverAcrossRules),
            "{second} after {first}"
        );
        assert_eq!(ticket.state(), &TicketState::Pending);
        assert!(ticket.approvals_by_rule()[&rule(RULE_B)].is_empty());

        // A different person still completes the second rule.
        assert_eq!(
            approve(
                &world,
                &registry,
                &mut ticket,
                "person:bob",
                &world.keys.bob,
                RULE_B,
                &none,
                at(60)
            ),
            Ok(TicketProgress::AllRulesApproved)
        );
        assert_eq!(ticket.state(), &TicketState::Approved);
    }
}

#[test]
fn a_case_variant_cannot_be_the_second_approver_of_one_rule() {
    let world = TestWorld::new();
    let alice_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Alice",
            0xa1,
            &alice_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let mut ticket = register(
        &world,
        &registry,
        vec![finance_hold(RULE_A, ApproverCount::Two)],
        &none,
        true,
    )
    .unwrap();
    approve(
        &world,
        &registry,
        &mut ticket,
        "person:alice",
        &world.keys.alice_primary,
        RULE_A,
        &none,
        at(10),
    )
    .unwrap();
    assert_eq!(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:Alice",
            &alice_upper,
            RULE_A,
            &none,
            at(30)
        ),
        Err(ApprovalError::DuplicateApproverForRule)
    );
    assert_eq!(ticket.approvals_by_rule()[&rule(RULE_A)].len(), 1);
    assert_eq!(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_A,
            &none,
            at(60)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}

#[test]
fn registration_counts_the_spellings_of_one_person_as_one_person_on_duty() {
    // `audit-oncall` has one human, Carol. Enrolled under a second spelling she is still
    // one human, so a rule that needs two people, or two rules that each need their own,
    // cannot be satisfied and must be refused when the ticket is registered.
    let world = TestWorld::new();
    let carol_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Carol",
            0xa2,
            &carol_upper,
            false,
            "audit-leads",
            "audit-oncall",
        );
    });
    let none = ExclusionContext::default();
    let audit = |rule_id: &str, count| group_hold(rule_id, "audit-leads", "audit-oncall", count);

    assert_eq!(
        register(
            &world,
            &registry,
            vec![audit(RULE_A, ApproverCount::Two)],
            &none,
            true
        )
        .unwrap_err(),
        ApprovalError::ApproverUnavailable
    );
    let two_rules = || {
        vec![
            audit(RULE_A, ApproverCount::One),
            audit(RULE_B, ApproverCount::One),
        ]
    };
    assert_eq!(
        register(&world, &registry, two_rules(), &none, true).unwrap_err(),
        ApprovalError::ApproverUnavailable
    );
    let subject = world.sample_subject(&[RULE_A, RULE_B], at(900));
    assert_eq!(
        check_on_duty_availability(&registry, &two_rules(), &subject, &none, true, T0),
        Err(ApprovalError::ApproverUnavailable)
    );

    // Unchanged: one person may cover both rules when the ticket opts out, and one rule
    // that needs one person is satisfiable by Carol.
    assert!(register(&world, &registry, two_rules(), &none, false).is_ok());
    assert!(
        register(
            &world,
            &registry,
            vec![audit(RULE_A, ApproverCount::One)],
            &none,
            true
        )
        .is_ok()
    );
}

#[test]
fn the_requesting_user_cannot_approve_under_another_spelling() {
    // `person:requester` is the user in `sub`. The same human enrolled as
    // `person:Requester` has another user handle, which is all the old check compared.
    let world = TestWorld::new();
    let requester_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Requester",
            0xa3,
            &requester_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let mut ticket = register(
        &world,
        &registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &none,
        true,
    )
    .unwrap();
    not_eligible(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:Requester",
            &requester_upper,
            RULE_A,
            &none,
            at(10),
        ),
        "requesting user in sub cannot approve a group hold",
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
    assert_eq!(ticket.wrong_code_attempts(), 0);

    // Nor deny: a denial is an approver's act, and the requester is not an approver here.
    assert_eq!(
        ticket.deny(
            &person("person:Requester"),
            &rule(RULE_A),
            &registry,
            &none,
            at(20)
        ),
        Err(ApprovalError::NotEligible(
            "requesting user in sub cannot approve a group hold"
        ))
    );
    assert_eq!(ticket.state(), &TicketState::Pending);

    // Unchanged: the exact spelling is refused as before, and someone else approves.
    not_eligible(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:requester",
            &world.keys.requester,
            RULE_A,
            &none,
            at(30),
        ),
        "requesting user in sub cannot approve a group hold",
    );
    assert_eq!(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:alice",
            &world.keys.alice_primary,
            RULE_A,
            &none,
            at(60)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}

#[test]
fn the_user_of_a_linked_tree_cannot_approve_under_another_spelling() {
    let world = TestWorld::new();
    let linked_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Linked-User",
            0xa4,
            &linked_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let exclusions = ExclusionContext {
        linked_subjects: BTreeSet::from([world.linked_user_handle.clone()]),
        ..ExclusionContext::default()
    };
    let mut ticket = register(
        &world,
        &registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &exclusions,
        true,
    )
    .unwrap();
    for (who, key) in [
        ("person:Linked-User", &linked_upper),
        ("person:linked-user", &world.keys.linked_user),
    ] {
        not_eligible(
            approve(
                &world,
                &registry,
                &mut ticket,
                who,
                key,
                RULE_A,
                &exclusions,
                at(10),
            ),
            "user of a linked delegation tree cannot approve a group hold",
        );
    }
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn agent_owners_cannot_approve_under_another_spelling() {
    let world = TestWorld::new();
    let owner_upper = new_key();
    let linked_owner_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Owner-Reconciler",
            0xa5,
            &owner_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
        enrol(
            file,
            "person:OWNER-LINKED",
            0xa6,
            &linked_owner_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    // The reconciler is in the actor chain; the linked worker is in a linked tree's.
    let exclusions = ExclusionContext {
        linked_actor_chains: vec![
            SpiffeId::parse("spiffe://eval.example/ns/finance/sa/linked-worker").unwrap(),
        ],
        ..ExclusionContext::default()
    };
    let mut ticket = register(
        &world,
        &registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &exclusions,
        true,
    )
    .unwrap();
    for (who, key) in [
        ("person:Owner-Reconciler", &owner_upper),
        ("person:OWNER-LINKED", &linked_owner_upper),
        ("person:owner-reconciler", &world.keys.owner_reconciler),
        ("person:owner-linked", &world.keys.owner_linked),
    ] {
        not_eligible(
            approve(
                &world,
                &registry,
                &mut ticket,
                who,
                key,
                RULE_A,
                &exclusions,
                at(10),
            ),
            "owner of an agent in the actor chain or linked tree cannot approve",
        );
    }
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn exclusion_and_revocation_lists_apply_to_every_spelling() {
    let world = TestWorld::new();
    let hold = || vec![finance_hold(RULE_A, ApproverCount::One)];

    // A person the caller excludes, spelled as the mint log spells them.
    let excluded = ExclusionContext {
        extra_excluded_people: BTreeSet::from([person("person:BOB")]),
        ..ExclusionContext::default()
    };
    let mut ticket = register(&world, &world.registry, hold(), &excluded, true).unwrap();
    not_eligible(
        approve(
            &world,
            &world.registry,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_A,
            &excluded,
            at(10),
        ),
        "owner of an agent in the actor chain or linked tree cannot approve",
    );

    // A person the identity provider deactivated, spelled as its feed spells them.
    let revoked = ExclusionContext {
        live_revoked_people: BTreeSet::from([person("Person:Bob")]),
        ..ExclusionContext::default()
    };
    let mut ticket = register(&world, &world.registry, hold(), &revoked, true).unwrap();
    not_eligible(
        approve(
            &world,
            &world.registry,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_A,
            &revoked,
            at(10),
        ),
        "approver has been revoked or deactivated",
    );

    // Unchanged: with neither list, Bob approves.
    let none = ExclusionContext::default();
    let mut ticket = register(&world, &world.registry, hold(), &none, true).unwrap();
    assert_eq!(
        approve(
            &world,
            &world.registry,
            &mut ticket,
            "person:bob",
            &world.keys.bob,
            RULE_A,
            &none,
            at(10)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}

#[test]
fn a_person_revoked_in_the_registry_cannot_approve_under_another_spelling() {
    // `person:revoked-dave` is revoked. Enrolled again as `person:Revoked-Dave`, unrevoked,
    // he is the same revoked person.
    let world = TestWorld::new();
    let dave_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Revoked-Dave",
            0xa7,
            &dave_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let mut ticket = register(
        &world,
        &registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &none,
        true,
    )
    .unwrap();
    not_eligible(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:Revoked-Dave",
            &dave_upper,
            RULE_A,
            &none,
            at(10),
        ),
        "approver has been revoked or deactivated",
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn an_approval_is_withdrawn_at_the_mint_when_another_spelling_of_the_approver_is_revoked() {
    let world = TestWorld::new();
    let none = ExclusionContext::default();
    let spec = world.default_spec(vec![finance_hold(RULE_A, ApproverCount::One)]);
    let subject = spec.subject.clone();
    let mut ticket = Ticket::register(spec, &world.registry, &none).unwrap();
    assert_eq!(
        approve(
            &world,
            &world.registry,
            &mut ticket,
            "person:alice",
            &world.keys.alice_primary,
            RULE_A,
            &none,
            at(10)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );

    // A later Registry carries Alice a second time, spelled differently and revoked.
    let alice_upper = new_key();
    let later = world.registry_with(|file| {
        enrol(
            file,
            "person:ALICE",
            0xa8,
            &alice_upper,
            true,
            "finance-approvers",
            "finance-oncall",
        );
    });
    assert_eq!(
        ticket
            .redeem_at_mint(
                &subject,
                OperationId::from_random([0x31; 16]),
                &later,
                &none,
                at(60)
            )
            .unwrap_err(),
        ApprovalError::NotApproved
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
    assert!(ticket.approvals_by_rule()[&rule(RULE_A)].is_empty());
}

#[test]
fn deactivating_any_spelling_of_the_self_approving_user_voids_the_ticket() {
    let world = TestWorld::new();
    let none = ExclusionContext::default();
    let self_ticket = || {
        let mut spec = world.default_spec(vec![self_hold(RULE_A, CodeMode::Compare)]);
        spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
        spec.effect = Effect::Additive;
        Ticket::register(spec, &world.registry, &none).unwrap()
    };

    // The identity provider's event spells the person its own way.
    for spelling in ["person:requester", "person:REQUESTER", "Person:Requester"] {
        let mut ticket = self_ticket();
        ticket.deactivate_person(&person(spelling), &world.registry);
        assert_eq!(
            ticket.state(),
            &TicketState::Void(VoidReason::ApproverDeactivated),
            "{spelling}"
        );
    }

    // Unchanged: deactivating somebody else leaves the ticket alone.
    let mut ticket = self_ticket();
    ticket.deactivate_person(&person("person:alice"), &world.registry);
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn distinct_people_still_approve_and_a_mixed_case_identifier_is_an_ordinary_person() {
    // Folding case must not cost anyone their own standing: a person whose only
    // identifier has capitals approves like anyone else and is recorded as spelled.
    let world = TestWorld::new();
    let erin = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Erin.O-Neil",
            0xa9,
            &erin,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let spec = {
        let mut spec = world.default_spec(vec![
            finance_hold(RULE_A, ApproverCount::Two),
            finance_hold(RULE_B, ApproverCount::One),
        ]);
        spec.distinct_person_across_rules = true;
        spec
    };
    let subject = spec.subject.clone();
    let mut ticket = Ticket::register(spec, &registry, &none).unwrap();
    for (who, key, for_rule, now, expected) in [
        (
            "person:alice",
            &world.keys.alice_primary,
            RULE_A,
            10,
            TicketProgress::StillPending {
                unsatisfied_rules: 2,
            },
        ),
        (
            "person:Erin.O-Neil",
            &erin,
            RULE_A,
            30,
            TicketProgress::StillPending {
                unsatisfied_rules: 1,
            },
        ),
        (
            "person:bob",
            &world.keys.bob,
            RULE_B,
            60,
            TicketProgress::AllRulesApproved,
        ),
    ] {
        assert_eq!(
            approve(
                &world,
                &registry,
                &mut ticket,
                who,
                key,
                for_rule,
                &none,
                at(now)
            ),
            Ok(expected),
            "{who}"
        );
    }
    assert!(ticket.approvals_by_rule()[&rule(RULE_A)].contains_key(&person("person:Erin.O-Neil")));

    let redemption = ticket
        .redeem_at_mint(
            &subject,
            OperationId::from_random([0x32; 16]),
            &registry,
            &none,
            at(120),
        )
        .unwrap();
    let recorded: BTreeSet<&str> = redemption
        .approval_use
        .approvers
        .as_slice()
        .iter()
        .map(|a| a.person.as_str())
        .collect();
    assert_eq!(
        recorded,
        BTreeSet::from(["person:alice", "person:bob", "person:Erin.O-Neil"])
    );
}

#[test]
fn the_same_spelling_is_refused_and_allowed_exactly_as_before() {
    // The cases the duplicate checks already handled, where the identifier is the same
    // text both times, come out as they did before EM-03b.
    let world = TestWorld::new();
    let alice_upper = new_key();
    let registry = world.registry_with(|file| {
        enrol(
            file,
            "person:Alice",
            0xa1,
            &alice_upper,
            false,
            "finance-approvers",
            "finance-oncall",
        );
    });
    let none = ExclusionContext::default();
    let alice = |ticket: &mut Ticket, for_rule: &str, seconds: u64| {
        approve(
            &world,
            &registry,
            ticket,
            "person:alice",
            &world.keys.alice_primary,
            for_rule,
            &none,
            at(seconds),
        )
    };
    let one_left = Ok(TicketProgress::StillPending {
        unsatisfied_rules: 1,
    });
    let two_rules = || {
        vec![
            finance_hold(RULE_A, ApproverCount::One),
            finance_hold(RULE_B, ApproverCount::One),
        ]
    };

    // The same person twice for one rule that needs two people.
    let two_people = vec![finance_hold(RULE_A, ApproverCount::Two)];
    let mut ticket = register(&world, &registry, two_people, &none, true).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_A, 30),
        Err(ApprovalError::DuplicateApproverForRule)
    );

    // The same person for two rules, where people must be distinct across rules.
    let mut ticket = register(&world, &registry, two_rules(), &none, true).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_B, 30),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );

    // Where the policy lets one person cover several rules, the same person may, under
    // the same spelling or another: the key refuses a second person, it never refuses the
    // first one twice.
    let mut ticket = register(&world, &registry, two_rules(), &none, false).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_B, 30),
        Ok(TicketProgress::AllRulesApproved)
    );
    let mut ticket = register(&world, &registry, two_rules(), &none, false).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        approve(
            &world,
            &registry,
            &mut ticket,
            "person:Alice",
            &alice_upper,
            RULE_B,
            &none,
            at(30)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}
