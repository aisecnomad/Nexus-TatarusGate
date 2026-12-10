//! Adversarial security tests and property-based state-machine invariants for `tatarus-approval`.
#![cfg(test)]

mod common;

use std::time::Duration;

use proptest::prelude::*;
use tatarus_approval::{
    AdmissionOutcome, ApprovalError, ApproverCount, AssertionResponse, Ceremony, CodeMode,
    EntryCodeKey, ExclusionContext, Lane, PreviewBinding, RetryCaller, ThroughputGovernor,
    ThroughputLimits, ThroughputRefusal, Ticket, TicketState, der_signature_to_fixed,
    verify_assertion,
};
use tatarus_core::{
    ActionClass, ActionClasses, Effect, Namespace, OperationId, PersonId, SpiffeId, Subject,
    TicketId, Txn, UserHandle,
};
use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey, b64url_encode};
use tatarus_registry::{ApproverEntry, Credential, CredentialId};

use crate::common::{
    RP_ID, T0, TestWorld, build_es256_assertion, display_witness, fixed_es256_to_der, group_hold,
    self_hold, witnessed_key,
};

const UP_UV: u8 = 0x01 | 0x04;

/// P-256 curve group order `n` in big-endian bytes.
const P256_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn negate_mod_p256_n(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let ni = u16::from(P256_ORDER_N[i]);
        let si = u16::from(s[i]).saturating_add(borrow);
        if ni >= si {
            out[i] = u8::try_from(ni.saturating_sub(si)).unwrap();
            borrow = 0;
        } else {
            out[i] = u8::try_from(ni.saturating_add(256).saturating_sub(si)).unwrap();
            borrow = 1;
        }
    }
    out
}

#[test]
fn ecdsa_malleable_twin_signature_cannot_replay_an_assertion_or_satisfy_second_approver() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x51; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    let hold = group_hold(
        "finance::two_person",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::Two,
    );
    let rule_id = hold.rule.clone();
    let mut ticket =
        Ticket::register(world.default_spec(vec![hold]), &world.registry, &exclusions).unwrap();
    let code = entry_key.code_for(ticket.h());

    let (challenge_id, _) = ticket.issue_challenge(&rule_id, T0).unwrap();
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let cred = &alice.credentials[0];
    let built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge_id,
        ticket.h(),
        UP_UV,
        1,
    );
    let pinned_h = *ticket.h();
    let ceremony = Ceremony {
        challenge_id,
        h: &pinned_h,
        rule_id: &rule_id,
    };

    // Original signature verifies and records Alice's approval.
    let va_orig = verify_assertion(
        &world.rp,
        alice,
        cred,
        0,
        &ceremony,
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
            va_orig,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();

    // Construct the valid malleable ECDSA twin `(r, n - s)` over the exact same payload!
    let fixed = der_signature_to_fixed(&built.signature_der).unwrap();
    let mut s_arr = [0_u8; 32];
    s_arr.copy_from_slice(&fixed[32..]);
    let neg_s = negate_mod_p256_n(&s_arr);
    let mut twin_fixed = [0_u8; 64];
    twin_fixed[..32].copy_from_slice(&fixed[..32]);
    twin_fixed[32..].copy_from_slice(&neg_s);
    let twin_der = fixed_es256_to_der(&twin_fixed);
    assert_ne!(twin_der, built.signature_der);

    // Cryptographically the twin is a valid ES256 signature, yet Ticket refuses it as ChallengeInvalid!
    let va_twin = verify_assertion(
        &world.rp,
        alice,
        cred,
        0,
        &ceremony,
        &AssertionResponse {
            credential_id: cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &twin_der,
        },
    )
    .unwrap();
    assert_eq!(
        ticket.record_assertion(
            va_twin,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(6)),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
}

#[test]
fn assertion_verified_against_unregistered_or_rotated_credential_is_refused_by_active_registry() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x52; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    let hold = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let mut ticket =
        Ticket::register(world.default_spec(vec![hold]), &world.registry, &exclusions).unwrap();
    let (challenge_id, _) = ticket.issue_challenge(&rule_id, T0).unwrap();

    // Forge an ApproverEntry claiming `person:alice` with a rogue ES256 key not in `world.registry`.
    let rogue_key = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
    let rogue_cred = Credential {
        credential_id: CredentialId::parse(&b64url_encode(&[0xfe; 16])).unwrap(),
        public_key: rogue_key.public_key(),
        rp_id: RP_ID.to_owned(),
        enrolled_at: T0,
    };
    let rogue_entry = ApproverEntry {
        person: PersonId::parse("person:alice").unwrap(),
        user: Some(world.alice_user.clone()),
        credentials: vec![rogue_cred.clone()],
        revoked: false,
    };
    let built = build_es256_assertion(&world.rp, &rogue_key, &challenge_id, ticket.h(), UP_UV, 1);
    let va_rogue = verify_assertion(
        &world.rp,
        &rogue_entry,
        &rogue_cred,
        0,
        &Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &rule_id,
        },
        &AssertionResponse {
            credential_id: rogue_cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();

    let code = entry_key.code_for(ticket.h());
    let err = ticket
        .record_assertion(
            va_rogue,
            Some(code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap_err();
    assert!(matches!(err, ApprovalError::NotEligible(_)));
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn intercepted_assertion_after_wrong_entry_code_cannot_be_replayed_with_guessed_code() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let master = Secret::new(&[0x53; 32]);
    let entry_key =
        EntryCodeKey::derive(&master, &Namespace::parse("finance").unwrap(), 20_400).unwrap();

    let hold = group_hold(
        "finance::grp",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    );
    let rule_id = hold.rule.clone();
    let mut ticket =
        Ticket::register(world.default_spec(vec![hold]), &world.registry, &exclusions).unwrap();
    let real_code = entry_key.code_for(ticket.h());

    let (challenge_id, _) = ticket.issue_challenge(&rule_id, T0).unwrap();
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let cred = &alice.credentials[0];
    let built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &challenge_id,
        ticket.h(),
        UP_UV,
        1,
    );
    let va = verify_assertion(
        &world.rp,
        alice,
        cred,
        0,
        &Ceremony {
            challenge_id,
            h: ticket.h(),
            rule_id: &rule_id,
        },
        &AssertionResponse {
            credential_id: cred.credential_id.as_str(),
            authenticator_data: &built.auth_data,
            client_data_json: &built.client_data_json,
            signature: &built.signature_der,
        },
    )
    .unwrap();

    // First attempt submits a wrong code -> consumes `challenge_id`.
    assert_eq!(
        ticket.record_assertion(
            va.clone(),
            Some("00000000"),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(4)),
        ),
        Err(ApprovalError::EntryCodeInvalid)
    );

    // Replaying the SAME `va` without a fresh hardware signature is refused even with `real_code`!
    assert_eq!(
        ticket.record_assertion(
            va,
            Some(real_code.expose()),
            Some(&entry_key),
            &world.registry,
            &exclusions,
            T0.plus(Duration::from_secs(5)),
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
}

#[test]
fn clock_rollback_does_not_evict_hourly_rate_reservations() {
    let mut gov = ThroughputGovernor::new(ThroughputLimits {
        per_agent_hour: 2,
        ..ThroughputLimits::default()
    });
    let agent = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
    let sub = Subject::User(UserHandle::from_bytes([0x01; 8]));
    let team = Namespace::parse("finance").unwrap();

    for i in [1_u8, 2_u8] {
        let out = gov.admit(
            tatarus_approval::ApprovalRequest {
                ticket_id: TicketId::from_random([i; 16]),
                request_key: witnessed_key(&[i]),
                txn: Txn::from_random([i; 16]),
                agent: agent.clone(),
                sub: sub.clone(),
                team: team.clone(),
                group: None,
                lane: Lane::InteractivePersonal,
            },
            &display_witness(&[i]),
            T0.plus(Duration::from_secs(600)),
        );
        assert!(matches!(out, AdmissionOutcome::Admitted { .. }));
    }

    // Clock steps backwards by 5 minutes (`T0 + 300s < T0 + 600s`): the 2 arrivals MUST still count!
    let back = gov.admit(
        tatarus_approval::ApprovalRequest {
            ticket_id: TicketId::from_random([3; 16]),
            request_key: witnessed_key(&[3]),
            txn: Txn::from_random([3; 16]),
            agent,
            sub,
            team,
            group: None,
            lane: Lane::InteractivePersonal,
        },
        &display_witness(&[3]),
        T0.plus(Duration::from_secs(300)),
    );
    assert!(matches!(
        back,
        AdmissionOutcome::Refused {
            refusal: ThroughputRefusal::AgentHourlyRate,
            ..
        }
    ));
}

proptest! {
    #[test]
    fn prop_terminal_ticket_states_are_strictly_absorbing(
        terminal_choice in 0_u8..4,
        extra_ops in proptest::collection::vec(0_u8..5, 1..12),
    ) {
        let world = TestWorld::new();
        let exclusions = ExclusionContext::default();
        let hold = self_hold("finance::own", CodeMode::Compare);
        let rule_id = hold.rule.clone();
        let mut spec = world.default_spec(vec![hold]);
        spec.action_classes = ActionClasses::try_from(vec![ActionClass::InternalRecord]).unwrap();
        spec.effect = Effect::Additive;
        let recomputed = spec.subject.clone();
        let mut ticket = Ticket::register(spec, &world.registry, &exclusions).unwrap();

        let now = T0.plus(Duration::from_secs(5));
        // Drive ticket into one of the 4 terminal states: Redeemed, Denied, Expired, Void.
        match terminal_choice {
            0 => {
                let (ch, _) = ticket.issue_challenge(&rule_id, T0).unwrap();
                let req = world.registry.approver_by_person(&PersonId::parse("person:requester").unwrap()).unwrap();
                let cred = &req.credentials[0];
                let b = build_es256_assertion(&world.rp, &world.keys.requester, &ch, ticket.h(), UP_UV, 1);
                let va = verify_assertion(
                    &world.rp,
                    req,
                    cred,
                    0,
                    &Ceremony { challenge_id: ch, h: ticket.h(), rule_id: &rule_id },
                    &AssertionResponse {
                        credential_id: cred.credential_id.as_str(),
                        authenticator_data: &b.auth_data,
                        client_data_json: &b.client_data_json,
                        signature: &b.signature_der,
                    },
                ).unwrap();
                ticket.record_assertion(va, None, None, &world.registry, &exclusions, now).unwrap();
                ticket.redeem_at_mint(
                    &recomputed,
                    OperationId::from_random([0x77; 16]),
                    &world.registry,
                    &exclusions,
                    now,
                ).unwrap();
            }
            1 => {
                ticket.deny(&PersonId::parse("person:requester").unwrap(), &rule_id, &world.registry, &exclusions, now).unwrap();
            }
            2 => {
                let exp_res = ticket.issue_challenge(&rule_id, T0.plus(Duration::from_secs(3600)));
                prop_assert!(exp_res.is_err());
            }
            _ => {
                let mut drifted = recomputed.clone();
                drifted.preview = PreviewBinding::NotSupported;
                let void_res = ticket.verify_for_engine(
                    &drifted,
                    RetryCaller {
                        sub: &Subject::User(world.requester_user.clone()),
                        actor: &SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler")
                            .unwrap(),
                        txn: &Txn::from_random([0xab; 16]),
                    },
                    &world.registry,
                    &exclusions,
                    now,
                );
                prop_assert!(void_res.is_err());
            }
        }

        let terminal_snapshot = ticket.state().clone();
        prop_assert!(!matches!(terminal_snapshot, TicketState::Pending | TicketState::Approved));

        for op in extra_ops {
            match op {
                0 => { prop_assert!(ticket.issue_challenge(&rule_id, now).is_err()); }
                1 => { prop_assert!(ticket.deny(&PersonId::parse("person:requester").unwrap(), &rule_id, &world.registry, &exclusions, now).is_err()); }
                2 => { ticket.deactivate_person(&PersonId::parse("person:requester").unwrap(), &world.registry); }
                3 => {
                    let caller_sub = Subject::User(world.requester_user.clone());
                    let caller_actor = SpiffeId::parse("spiffe://eval.example/ns/finance/sa/reconciler").unwrap();
                    let caller_txn = Txn::from_random([0xab; 16]);
                    let res = ticket.verify_for_engine(
                        &recomputed,
                        RetryCaller {
                            sub: &caller_sub,
                            actor: &caller_actor,
                            txn: &caller_txn,
                        },
                        &world.registry,
                        &exclusions,
                        now,
                    );
                    prop_assert!(res.is_err());
                }
                _ => {
                    prop_assert!(ticket.redeem_at_mint(
                        &recomputed,
                        OperationId::from_random([0x88; 16]),
                        &world.registry,
                        &exclusions,
                        now,
                    ).is_err());
                }
            }
            prop_assert_eq!(ticket.state(), &terminal_snapshot);
        }
    }
}
