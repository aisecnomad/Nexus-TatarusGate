//! One person is one person under every spelling of their identifier (EM-03b, ledger T-022b).
//!
//! Since EM-H5 a Registry holds one spelling per person: it refuses two approvers whose
//! identifiers differ only in letter case (the first test shows such a file does not load).
//! A person still reaches a ticket under more than one spelling. A later Registry may
//! respell an approver while a ticket is open, and the agent entries, the caller's exclusion
//! list, the identity provider's revocation feed and its deactivation events each spell the
//! identifier their own way. The ticket must count the spellings as one human: one approval
//! per rule, one rule per ticket when people must be distinct across rules, and every
//! exclusion that names one spelling applies to the other.
#![cfg(test)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, CodeMode, EntryCodeKey,
    ExclusionContext, HoldingRule, Ticket, TicketProgress, TicketState, VoidReason,
    verify_assertion,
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

/// Renames the approver `from` to `to` throughout `file`: the approver entry, its group
/// memberships and its rota places. The credential, user handle and revocation stay as they
/// are, so the result is the same human under a corrected spelling. Agent owners keep their
/// spelling.
fn respell(file: &mut RegistryFile, from: &str, to: &str) {
    let (from, to) = (person(from), person(to));
    let rename = |id: &mut PersonId| {
        if *id == from {
            *id = to.clone();
        }
    };
    let entry = file
        .approvers
        .iter_mut()
        .find(|entry| entry.person == from)
        .expect("respell names an enrolled approver");
    entry.person = to.clone();
    for group in &mut file.groups {
        group.members.iter_mut().for_each(&rename);
    }
    for rota in &mut file.rotas {
        match &mut rota.schedule {
            RotaSchedule::AlwaysOn(people) => people.iter_mut().for_each(&rename),
            RotaSchedule::Shifts(shifts) => shifts
                .iter_mut()
                .for_each(|shift| rename(&mut shift.person)),
        }
    }
}

/// The next Registry, in which the approver `from` is spelled `to`.
fn respelled(world: &TestWorld, from: &str, to: &str) -> Registry {
    world.registry_with(|file| respell(file, from, to))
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
#[should_panic(expected = "ApproverCaseTwin")]
fn a_registry_that_enrols_two_spellings_of_one_person_does_not_load() {
    // EM-H5: one Registry holds one spelling per person. Before it, the Registry enrolled
    // `person:carol` and `person:Carol` side by side, and the ticket had to count the two
    // as one human on duty, and to read a revocation of either as a revocation of both.
    // The Registry's own tests cover every spelling, the order and the revoked twin.
    let world = TestWorld::new();
    let _ = world.registry_with(|file| {
        enrol(
            file,
            "person:Carol",
            0xa2,
            &new_key(),
            false,
            "audit-leads",
            "audit-oncall",
        );
    });
}

#[test]
fn a_person_respelled_by_a_later_registry_cannot_satisfy_two_rules() {
    let world = TestWorld::new();
    let upper = respelled(&world, "person:alice", "person:Alice");
    let none = ExclusionContext::default();
    let holds = || {
        vec![
            finance_hold(RULE_A, ApproverCount::One),
            finance_hold(RULE_B, ApproverCount::One),
        ]
    };

    // Whichever spelling signs first, the other spelling is the same person.
    for ((first_registry, first), (second_registry, second)) in [
        ((&world.registry, "person:alice"), (&upper, "person:Alice")),
        ((&upper, "person:Alice"), (&world.registry, "person:alice")),
    ] {
        let mut ticket = register(&world, first_registry, holds(), &none, true).unwrap();
        assert_eq!(
            approve(
                &world,
                first_registry,
                &mut ticket,
                first,
                &world.keys.alice_primary,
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
                second_registry,
                &mut ticket,
                second,
                &world.keys.alice_primary,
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
                second_registry,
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
fn a_person_respelled_by_a_later_registry_cannot_be_the_second_approver_of_one_rule() {
    let world = TestWorld::new();
    let upper = respelled(&world, "person:alice", "person:Alice");
    let none = ExclusionContext::default();
    let mut ticket = register(
        &world,
        &world.registry,
        vec![finance_hold(RULE_A, ApproverCount::Two)],
        &none,
        true,
    )
    .unwrap();
    approve(
        &world,
        &world.registry,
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
            &upper,
            &mut ticket,
            "person:Alice",
            &world.keys.alice_primary,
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
            &upper,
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
fn the_requesting_user_cannot_approve_after_a_respelling() {
    // `person:requester` is the user in `sub`. A later Registry that respells them as
    // `person:Requester` still names the same human.
    let world = TestWorld::new();
    let upper = respelled(&world, "person:requester", "person:Requester");
    let none = ExclusionContext::default();
    let mut ticket = register(
        &world,
        &world.registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &none,
        true,
    )
    .unwrap();
    not_eligible(
        approve(
            &world,
            &upper,
            &mut ticket,
            "person:Requester",
            &world.keys.requester,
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
            &upper,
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
            &world.registry,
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
            &world.registry,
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
fn the_user_of_a_linked_tree_cannot_approve_after_a_respelling() {
    let world = TestWorld::new();
    let upper = respelled(&world, "person:linked-user", "person:Linked-User");
    let exclusions = ExclusionContext {
        linked_subjects: BTreeSet::from([world.linked_user_handle.clone()]),
        ..ExclusionContext::default()
    };
    let mut ticket = register(
        &world,
        &world.registry,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &exclusions,
        true,
    )
    .unwrap();
    for (registry, who) in [
        (&upper, "person:Linked-User"),
        (&world.registry, "person:linked-user"),
    ] {
        not_eligible(
            approve(
                &world,
                registry,
                &mut ticket,
                who,
                &world.keys.linked_user,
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
    // The agent entries name their owners `person:owner-reconciler` and
    // `person:owner-linked`. The approver table may spell the same people differently,
    // and the Registry does not tie an owner's spelling to an approver's.
    let world = TestWorld::new();
    let upper = world.registry_with(|file| {
        respell(file, "person:owner-reconciler", "person:Owner-Reconciler");
        respell(file, "person:owner-linked", "person:OWNER-LINKED");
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
        &upper,
        vec![finance_hold(RULE_A, ApproverCount::One)],
        &exclusions,
        true,
    )
    .unwrap();
    for (registry, who, key) in [
        (
            &upper,
            "person:Owner-Reconciler",
            &world.keys.owner_reconciler,
        ),
        (&upper, "person:OWNER-LINKED", &world.keys.owner_linked),
        (
            &world.registry,
            "person:owner-reconciler",
            &world.keys.owner_reconciler,
        ),
        (
            &world.registry,
            "person:owner-linked",
            &world.keys.owner_linked,
        ),
    ] {
        not_eligible(
            approve(
                &world,
                registry,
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
fn an_approval_is_withdrawn_at_the_mint_when_a_later_registry_revokes_the_respelled_approver() {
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

    // A later Registry spells Alice differently, and revokes her.
    let later = world.registry_with(|file| {
        respell(file, "person:alice", "person:ALICE");
        let alice = person("person:ALICE");
        file.approvers
            .iter_mut()
            .find(|entry| entry.person == alice)
            .unwrap()
            .revoked = true;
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
    let upper = respelled(&world, "person:alice", "person:Alice");
    let none = ExclusionContext::default();
    let alice = |ticket: &mut Ticket, for_rule: &str, seconds: u64| {
        approve(
            &world,
            &world.registry,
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
    let mut ticket = register(&world, &world.registry, two_people, &none, true).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_A, 30),
        Err(ApprovalError::DuplicateApproverForRule)
    );

    // The same person for two rules, where people must be distinct across rules.
    let mut ticket = register(&world, &world.registry, two_rules(), &none, true).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_B, 30),
        Err(ApprovalError::DuplicateApproverAcrossRules)
    );

    // Where the policy lets one person cover several rules, the same person may, under
    // the same spelling or another: the key refuses a second person, it never refuses the
    // first one twice.
    let mut ticket = register(&world, &world.registry, two_rules(), &none, false).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        alice(&mut ticket, RULE_B, 30),
        Ok(TicketProgress::AllRulesApproved)
    );
    let mut ticket = register(&world, &world.registry, two_rules(), &none, false).unwrap();
    assert_eq!(alice(&mut ticket, RULE_A, 10), one_left);
    assert_eq!(
        approve(
            &world,
            &upper,
            &mut ticket,
            "person:Alice",
            &world.keys.alice_primary,
            RULE_B,
            &none,
            at(30)
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}
