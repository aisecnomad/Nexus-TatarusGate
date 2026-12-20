//! A signed denial is only as good as the credential that signed it: when the
//! active Registry no longer binds that credential to that person and key, the
//! denial ends nothing, exactly as an approval would be refused at recording
//! (`APR-094`; CCA-032). Without this, a credential removed or re-keyed by the
//! operator could still move a pending ticket to `Denied` across a Registry
//! reload.
#![cfg(test)]

mod common;

use std::time::Duration;

use tatarus_approval::{
    ApprovalError, ApproverCount, AssertionResponse, Ceremony, ExclusionContext, SignedDecision,
    Ticket, TicketState, VerifiedDenial, verify_denial,
};
use tatarus_core::{PersonId, RuleId, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_registry::Registry;

use crate::common::{T0, TestWorld, build_es256_assertion_for, group_hold};

const UP_UV: u8 = 0x01 | 0x04;
const RULE: &str = "finance::grp";

fn person(id: &str) -> PersonId {
    PersonId::parse(id).unwrap()
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

fn ticket_for(world: &TestWorld) -> Ticket {
    let spec = world.default_spec(vec![group_hold(
        RULE,
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
}

/// Issues a denial challenge on `ticket` and has `who` sign it with credential
/// number `cred_idx` as enrolled in `registry`, verified against that Registry.
fn signed_denial(
    world: &TestWorld,
    registry: &Registry,
    ticket: &mut Ticket,
    who: &str,
    cred_idx: usize,
    key: &SigningKey,
    now: UnixMillis,
) -> VerifiedDenial {
    let rule = RuleId::parse(RULE).unwrap();
    let (challenge_id, _) = ticket.issue_denial_challenge(&rule, now).unwrap();
    let entry = registry.approver_by_person(&person(who)).unwrap();
    let cred = &entry.credentials[cred_idx];
    let built = build_es256_assertion_for(
        SignedDecision::Deny,
        &world.rp,
        key,
        &challenge_id,
        ticket.h(),
        UP_UV,
        1,
    );
    verify_denial(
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
    .unwrap()
}

fn deny(
    ticket: &mut Ticket,
    denial: &VerifiedDenial,
    registry: &Registry,
    now: UnixMillis,
) -> Result<(), ApprovalError> {
    ticket.deny_signed(denial, registry, &ExclusionContext::default(), now)
}

#[test]
fn a_still_bound_credential_denies_across_a_registry_reload() {
    let world = TestWorld::new();
    let mut ticket = ticket_for(&world);
    let denial = signed_denial(
        &world,
        &world.registry,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    );

    // A successor Registry that leaves Alice's credential alone still accepts it.
    let same = world.registry_with(|_| {});
    deny(&mut ticket, &denial, &same, at(15)).unwrap();
    assert!(matches!(
        ticket.state(),
        TicketState::Denied { by, .. } if by == &person("person:alice")
    ));
}

#[test]
fn a_removed_credential_cannot_deny() {
    let world = TestWorld::new();
    let mut ticket = ticket_for(&world);
    let denial = signed_denial(
        &world,
        &world.registry,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    );

    // The operator removes the credential. Alice keeps another one and is neither
    // revoked nor ejected from her group, so only the credential is gone.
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

    assert_eq!(
        deny(&mut ticket, &denial, &after, at(15)),
        Err(ApprovalError::NotEligible(
            "credential is not enrolled in the active Registry"
        ))
    );
    assert_eq!(ticket.state(), &TicketState::Pending);

    // The refusal spent nothing: the same signature, under the Registry that
    // still binds it, takes effect on the same challenge.
    deny(&mut ticket, &denial, &world.registry, at(20)).unwrap();
    assert!(matches!(ticket.state(), TicketState::Denied { .. }));
}

#[test]
fn a_re_keyed_credential_cannot_deny() {
    let world = TestWorld::new();
    let mut ticket = ticket_for(&world);
    let denial = signed_denial(
        &world,
        &world.registry,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    );

    // Same person, same credential id, different public key: the key that signed
    // is not the key the Registry now vouches for.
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
        deny(&mut ticket, &denial, &after, at(15)),
        Err(ApprovalError::NotEligible(
            "credential binding does not match active Registry entry"
        ))
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn a_credential_rebound_to_another_person_cannot_deny() {
    let world = TestWorld::new();
    let mut ticket = ticket_for(&world);
    let denial = signed_denial(
        &world,
        &world.registry,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_primary,
        at(10),
    );

    // Alice's first credential is re-enrolled under Bob. Both stay unrevoked and
    // eligible, so only the credential binding differs.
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
        deny(&mut ticket, &denial, &after, at(15)),
        Err(ApprovalError::NotEligible(
            "credential binding does not match active Registry entry"
        ))
    );
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn a_surviving_credential_denies_under_the_successor_registry() {
    let world = TestWorld::new();
    let mut ticket = ticket_for(&world);
    let after = world.registry_with(|file| {
        file.approvers
            .iter_mut()
            .find(|a| a.person == person("person:alice"))
            .unwrap()
            .credentials
            .remove(0);
    });

    // Alice signs with the credential the successor Registry still holds.
    let denial = signed_denial(
        &world,
        &after,
        &mut ticket,
        "person:alice",
        0,
        &world.keys.alice_secondary,
        at(10),
    );
    deny(&mut ticket, &denial, &after, at(15)).unwrap();
    assert!(matches!(ticket.state(), TicketState::Denied { .. }));
}
