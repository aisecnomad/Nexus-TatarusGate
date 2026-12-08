//! A recorded approval is only as good as the credential that signed it: when the
//! Registry no longer binds that credential to that person and key, the approval is
//! withdrawn at mint and at Engine retry even though the person is still unrevoked
//! and still eligible (`APR-094`, `APR-095`; CCA-032).
#![cfg(test)]

mod common;

use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, EntryCodeKey, ExclusionContext,
    RetryCaller, Ticket, TicketProgress, TicketState, verify_assertion,
};
use tatarus_core::{Namespace, OperationId, PersonId, RuleId, UnixMillis};
use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey};
use tatarus_registry::Registry;

use crate::common::{T0, TestWorld, build_es256_assertion, group_hold};

const UP_UV: u8 = 0x01 | 0x04;
const RULE: &str = "finance::grp";

fn entry_key() -> EntryCodeKey {
    let master = Secret::new(&[0x71; 32]);
    EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap()
}

fn person(id: &str) -> PersonId {
    PersonId::parse(id).unwrap()
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

/// Signs `ticket`'s `H` with `person`'s credential number `cred_idx` and records it.
fn approve(
    world: &TestWorld,
    ticket: &mut Ticket,
    who: &str,
    cred_idx: usize,
    key: &SigningKey,
    now: UnixMillis,
) -> Result<TicketProgress, ApprovalError> {
    let rule = RuleId::parse(RULE).unwrap();
    let (challenge_id, _) = ticket.issue_challenge(&rule, now).unwrap();
    let entry = world.registry.approver_by_person(&person(who)).unwrap();
    let cred = &entry.credentials[cred_idx];
    let built = build_es256_assertion(&world.rp, key, &challenge_id, ticket.h(), UP_UV, 1);
    let verified = verify_assertion(
        &world.rp,
        entry,
        cred,
        0,
        &Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &rule,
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
        now.plus(Duration::from_secs(5)),
    )
}

fn ticket_for(world: &TestWorld, count: ApproverCount) -> (Ticket, tatarus_approval::TicketSpec) {
    let spec = world.default_spec(vec![group_hold(
        RULE,
        "finance-approvers",
        "finance-oncall",
        count,
    )]);
    let ticket =
        Ticket::register(spec.clone(), &world.registry, &ExclusionContext::default()).unwrap();
    (ticket, spec)
}

fn redeem(
    ticket: &mut Ticket,
    spec: &tatarus_approval::TicketSpec,
    registry: &Registry,
    now: UnixMillis,
) -> Result<tatarus_approval::Redemption, ApprovalError> {
    ticket.redeem_at_mint(
        &spec.subject,
        OperationId::from_random([0x09; 16]),
        registry,
        &ExclusionContext::default(),
        now,
    )
}

#[test]
fn unchanged_registry_still_redeems() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();
    assert_eq!(ticket.state(), &TicketState::Approved);

    let same = world.registry_with(|_| {});
    redeem(&mut ticket, &spec, &same, at(60)).unwrap();
    assert!(matches!(ticket.state(), TicketState::Redeemed { .. }));
}

#[test]
fn removed_credential_withdraws_the_approval_it_signed() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();
    assert_eq!(ticket.state(), &TicketState::Approved);

    // The operator removes the compromised credential. Alice keeps another one and is
    // neither revoked nor ejected from her group.
    let after = world.registry_with(|file| {
        let alice = file
            .approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap();
        assert_eq!(alice.credentials.len(), 2);
        alice.credentials.remove(0);
    });
    assert!(
        !after
            .approver_by_person(&person("person:alice"))
            .unwrap()
            .revoked
    );

    let err = redeem(&mut ticket, &spec, &after, at(60)).unwrap_err();
    assert_eq!(err, ApprovalError::NotApproved);
    assert_eq!(ticket.state(), &TicketState::Pending);
    assert!(ticket.approvals_by_rule()[&RuleId::parse(RULE).unwrap()].is_empty());

    // The same holds for the Engine's retry verification.
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();
    let caller = RetryCaller {
        sub: &spec.subject.sub,
        actor: spec.subject.actor_chain.last().unwrap(),
        txn: &spec.subject.txn,
    };
    let err = ticket
        .verify_for_engine(
            &spec.subject,
            caller,
            &after,
            &ExclusionContext::default(),
            at(60),
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::NotApproved);
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn withdrawn_approval_can_be_replaced_through_a_remaining_credential() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();

    let after = world.registry_with(|file| {
        let alice = file
            .approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap();
        alice.credentials.remove(0);
    });
    assert_eq!(
        redeem(&mut ticket, &spec, &after, at(60)).unwrap_err(),
        ApprovalError::NotApproved
    );

    // Alice signs again with her surviving credential against the successor Registry.
    let rule = RuleId::parse(RULE).unwrap();
    let (challenge_id, _) = ticket.issue_challenge(&rule, at(70)).unwrap();
    let entry = after.approver_by_person(&person("person:alice")).unwrap();
    let cred = &entry.credentials[0];
    let built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_secondary,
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
            rule_id: &rule,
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
    ticket
        .record_assertion(
            verified,
            Some(code.expose()),
            Some(&ek),
            &after,
            &ExclusionContext::default(),
            at(75),
        )
        .unwrap();
    let redemption = redeem(&mut ticket, &spec, &after, at(80)).unwrap();
    let used = redemption.approval_use.approvers.as_slice();
    assert_eq!(used.len(), 1);
    assert_eq!(
        &used[0].key_id,
        &world.keys.alice_secondary.public_key().key_id()
    );
}

#[test]
fn credential_rebound_to_another_person_withdraws_the_approval() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();

    // Alice's first credential is re-enrolled under bob; both people stay unrevoked
    // and eligible, so only the credential binding differs.
    let after = world.registry_with(|file| {
        let moved = file
            .approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap()
            .credentials
            .remove(0);
        file.approvers
            .iter_mut()
            .find(|a| a.person == person("person:bob"))
            .unwrap()
            .credentials
            .push(moved);
    });

    assert_eq!(
        redeem(&mut ticket, &spec, &after, at(60)).unwrap_err(),
        ApprovalError::NotApproved
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn credential_id_reused_with_a_different_key_withdraws_the_approval() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::One);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();

    // Same person, same credential id, different public key: the key that signed is
    // not the key the Registry now vouches for.
    let replacement = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let after = world.registry_with(|file| {
        file.approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap()
            .credentials[0]
            .public_key = replacement.public_key();
    });

    assert_eq!(
        redeem(&mut ticket, &spec, &after, at(60)).unwrap_err(),
        ApprovalError::NotApproved
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn only_the_approval_with_the_removed_credential_is_withdrawn() {
    let world = TestWorld::new();
    let (mut ticket, spec) = ticket_for(&world, ApproverCount::Two);
    approve(
        &world,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    )
    .unwrap();
    approve(
        &world,
        &mut ticket,
        "person:bob",
        0,
        &world.keys.bob,
        at(20),
    )
    .unwrap();
    assert_eq!(ticket.state(), &TicketState::Approved);

    let after = world.registry_with(|file| {
        file.approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap()
            .credentials
            .remove(0);
    });
    assert_eq!(
        redeem(&mut ticket, &spec, &after, at(60)).unwrap_err(),
        ApprovalError::NotApproved
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
    let remaining = &ticket.approvals_by_rule()[&RuleId::parse(RULE).unwrap()];
    assert_eq!(remaining.len(), 1);
    assert!(remaining.contains_key(&person("person:bob")));
}
