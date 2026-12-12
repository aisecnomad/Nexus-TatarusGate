//! Signed browser payment data must match the immutable approval ticket.
#![cfg(test)]
mod common;

use common::{TestWorld, build_es256_assertion, fixed_es256_to_der};
use tatarus_approval::{
    AssertionError, AssertionResponse, Ceremony, ChallengeId, verify_assertion,
};
use tatarus_core::{PersonId, RuleId};
use tatarus_crypto::sha256;

fn sign_client_data(
    built: &mut common::BuiltAssertion,
    world: &TestWorld,
    data: &serde_json::Value,
) {
    built.client_data_json = serde_json::to_vec(data).unwrap();
    let mut signed = built.auth_data.clone();
    signed.extend_from_slice(sha256(&built.client_data_json).as_bytes());
    built.signature_der = fixed_es256_to_der(&world.keys.alice_primary.sign(&signed).unwrap());
}

fn response<'a>(built: &'a common::BuiltAssertion, id: &'a str) -> AssertionResponse<'a> {
    AssertionResponse {
        credential_id: id,
        authenticator_data: &built.auth_data,
        client_data_json: &built.client_data_json,
        signature: &built.signature_der,
    }
}

#[test]
fn ordinary_assertion_must_not_carry_payment_data() {
    let world = TestWorld::new();
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let cred = &alice.credentials[0];
    let ceremony = Ceremony {
        challenge_id: ChallengeId::from_bytes([0x33; 32]),
        h: &sha256(b"approved-wire-request"),
        rule_id: &RuleId::parse("finance::wire_hold").unwrap(),
    };
    let mut built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &ceremony.challenge_id,
        ceremony.h,
        5,
        1,
    );
    let mut data: serde_json::Value = serde_json::from_slice(&built.client_data_json).unwrap();
    data["payment"] = serde_json::json!({"payeeName":"acct_992"});
    sign_client_data(&mut built, &world, &data);
    assert_eq!(
        verify_assertion(
            &world.rp,
            alice,
            cred,
            0,
            &ceremony,
            &response(&built, cred.credential_id.as_str())
        ),
        Err(AssertionError::WrongCeremonyType)
    );
}

use common::{ORIGIN, RP_ID, T0, group_hold};
use std::time::Duration;
use tatarus_approval::{
    ApprovalError, ApproverCount, EntryCodeKey, ExclusionContext, Ticket, TicketProgress,
    TicketSpec, TicketState, payment::PaymentRoute,
};
use tatarus_core::Namespace;
use tatarus_crypto::Secret;

fn route_and_spec(world: &TestWorld) -> (PaymentRoute, TicketSpec) {
    let spec = world.default_spec(vec![group_hold(
        "finance::wire_hold",
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    (
        PaymentRoute {
            tenant: spec.tenant.clone(),
            backend: spec.subject.backend.clone(),
            target: spec.subject.target.clone(),
            tool: spec.subject.tool.clone(),
            tool_pin: spec.subject.tool_pin,
            rp: world.rp.clone(),
            instrument: "Treasury 1234".to_owned(),
            credential_ids: [alice.credentials[0].credential_id.clone()].into(),
        },
        spec,
    )
}

fn signed_display() -> serde_json::Value {
    serde_json::json!({
        "rpId": RP_ID,
        "topOrigin": ORIGIN,
        "payeeName": "acct_991",
        "total": {"currency": "USD", "value": "2500.00"},
        "instrument": {"displayName": "Treasury 1234", "icon": format!("{ORIGIN}/spc-instrument.png")}
    })
}

#[test]
fn exact_display_and_requested_signer_are_required_even_with_valid_signatures() {
    let world = TestWorld::new();
    let (route, spec) = route_and_spec(&world);
    let rule = spec.holds[0].rule.clone();
    let mut ticket =
        Ticket::register_payment(spec, &route, &world.registry, &ExclusionContext::default())
            .unwrap();
    let ceremony = Ceremony {
        challenge_id: ticket.issue_challenge(&rule, T0).unwrap().0,
        h: ticket.h(),
        rule_id: &rule,
    };
    let payment = ticket.payment().unwrap();
    let id = payment.credential_ids().next().unwrap().as_str();
    let mut built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &ceremony.challenge_id,
        ceremony.h,
        5,
        1,
    );
    let mut data: serde_json::Value = serde_json::from_slice(&built.client_data_json).unwrap();
    data["type"] = "payment.get".into();
    data["payment"] = signed_display();
    let verify = |b: &common::BuiltAssertion| {
        payment.verify(&world.registry, 0, &ceremony, &response(b, id))
    };
    for (path, wrong) in [
        ("/payment/payeeName", "acct_992"),
        ("/payment/total/currency", "EUR"),
        ("/payment/total/value", "2500.01"),
        ("/payment/total/value", "2500"),
        ("/payment/instrument/displayName", "Treasury 9999"),
        ("/payment/instrument/icon", "https://example.org/icon.png"),
        ("/payment/rpId", "eval.example"),
        ("/payment/topOrigin", "https://other.example"),
        ("/type", "webauthn.get"),
    ] {
        let mut modified = data.clone();
        *modified.pointer_mut(path).unwrap() = wrong.into();
        sign_client_data(&mut built, &world, &modified);
        assert_eq!(
            verify(&built),
            Err(AssertionError::WrongCeremonyType),
            "{path}"
        );
    }
    let mut extra = data.clone();
    extra["payment"]["payeeOrigin"] = "https://other.example".into();
    sign_client_data(&mut built, &world, &extra);
    assert_eq!(verify(&built), Err(AssertionError::WrongCeremonyType));
    let mut framed = data.clone();
    framed["crossOrigin"] = true.into();
    sign_client_data(&mut built, &world, &framed);
    assert_eq!(verify(&built), Err(AssertionError::CrossOriginFramed));
    sign_client_data(&mut built, &world, &data);
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let other = &alice.credentials[1];
    let mut signed = built.auth_data.clone();
    signed.extend_from_slice(sha256(&built.client_data_json).as_bytes());
    built.signature_der = fixed_es256_to_der(&world.keys.alice_secondary.sign(&signed).unwrap());
    assert_eq!(
        payment.verify(
            &world.registry,
            0,
            &ceremony,
            &response(&built, other.credential_id.as_str())
        ),
        Err(AssertionError::UnknownCredential)
    );
    assert_eq!(verify(&built), Err(AssertionError::InvalidSignature));
    assert_eq!(ticket.state(), &TicketState::Pending);
}

#[test]
fn no_downgrade_at_recording_normal_or_grace_path_and_correct_confirmation_succeeds() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let (route, spec) = route_and_spec(&world);
    let rule = spec.holds[0].rule.clone();
    let mut ticket =
        Ticket::register_payment(spec.clone(), &route, &world.registry, &exclusions).unwrap();
    let now = T0.plus(Duration::from_secs(5));
    let key =
        EntryCodeKey::derive_for_timestamp(&Secret::new(&[0x44; 32]), ticket.tenant(), T0).unwrap();
    let code = key.code_for(ticket.h());
    let h = *ticket.h();
    let ceremony = Ceremony {
        challenge_id: ticket.issue_challenge(&rule, T0).unwrap().0,
        h: &h,
        rule_id: &rule,
    };
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let cred = &alice.credentials[0];
    let id = cred.credential_id.as_str();
    let mut built = build_es256_assertion(
        &world.rp,
        &world.keys.alice_primary,
        &ceremony.challenge_id,
        &h,
        5,
        1,
    );
    let ordinary =
        verify_assertion(&world.rp, alice, cred, 0, &ceremony, &response(&built, id)).unwrap();
    assert_eq!(
        ticket.record_assertion(
            ordinary.clone(),
            Some(code.expose()),
            Some(&key),
            &world.registry,
            &exclusions,
            now
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
    assert_eq!(
        ticket.record_assertion_with_grace(
            ordinary,
            Some(code.expose()),
            Some(&key),
            None,
            Duration::ZERO,
            &world.registry,
            &exclusions,
            now
        ),
        Err(ApprovalError::ChallengeInvalid)
    );

    // Even a real payment assertion for this exact H and challenge, verified
    // against another instrument's trusted configuration, cannot be substituted.
    let mut data: serde_json::Value = serde_json::from_slice(&built.client_data_json).unwrap();
    data["type"] = "payment.get".into();
    data["payment"] = signed_display();
    let other = Ticket::register_payment(
        spec,
        &PaymentRoute {
            instrument: "Treasury 9999".into(),
            ..route
        },
        &world.registry,
        &exclusions,
    )
    .unwrap();
    data["payment"]["instrument"]["displayName"] = "Treasury 9999".into();
    sign_client_data(&mut built, &world, &data);
    let other_verified = other
        .payment()
        .unwrap()
        .verify(&world.registry, 0, &ceremony, &response(&built, id))
        .unwrap();
    assert_eq!(
        ticket.record_assertion(
            other_verified,
            Some(code.expose()),
            Some(&key),
            &world.registry,
            &exclusions,
            now
        ),
        Err(ApprovalError::ChallengeInvalid)
    );
    assert_eq!(ticket.state(), &TicketState::Pending);

    data["payment"] = signed_display();
    sign_client_data(&mut built, &world, &data);
    assert_eq!(
        ticket
            .payment()
            .unwrap()
            .verify(&world.registry, 1, &ceremony, &response(&built, id)),
        Err(AssertionError::ClonedAuthenticator)
    );
    let witness = ticket
        .payment()
        .unwrap()
        .verify(&world.registry, 0, &ceremony, &response(&built, id))
        .unwrap();
    assert_eq!(
        ticket.record_assertion(
            witness.clone(),
            Some(code.expose()),
            Some(&key),
            &world.registry,
            &exclusions,
            now
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
    assert_eq!(
        ticket.record_assertion(
            witness,
            Some(code.expose()),
            Some(&key),
            &world.registry,
            &exclusions,
            now
        ),
        Err(ApprovalError::NotPending)
    );
}

#[test]
fn registration_refuses_confused_authority_and_ambiguous_amounts() {
    let world = TestWorld::new();
    let (mut route, spec) = route_and_spec(&world);
    let register = |route: &PaymentRoute, spec| {
        Ticket::register_payment(spec, route, &world.registry, &ExclusionContext::default())
    };
    for (field, wrong) in [
        ("amount_minor", serde_json::json!(0)),
        ("amount_minor", serde_json::json!(1.01)),
        ("amount_minor", serde_json::json!(-1)),
        ("amount_minor", serde_json::json!("250000")),
        ("destination", serde_json::json!("acct_99\u{202e}1")),
        ("currency", serde_json::json!("JPY")),
        ("idempotencyKey", serde_json::json!("other")),
    ] {
        let mut bad = spec.clone();
        *bad.subject.arguments.get_mut(field).unwrap() =
            tatarus_canon::from_serde_json(&wrong).unwrap();
        assert!(register(&route, bad).is_err(), "{field}");
    }
    let mut penny = spec.clone();
    *penny.subject.arguments.get_mut("amount_minor").unwrap() =
        tatarus_canon::from_serde_json(&serde_json::json!(1)).unwrap();
    let ticket = register(&route, penny).unwrap();
    assert_eq!(
        ticket
            .payment()
            .unwrap()
            .display()
            .get("total")
            .unwrap()
            .get("value")
            .unwrap()
            .as_str(),
        Some("0.01")
    );
    let mut foreign = spec.clone();
    foreign.tenant = Namespace::parse("other").unwrap();
    assert!(register(&route, foreign).is_err());
    let mut unpinned = spec.clone();
    unpinned.subject.tool_pin = sha256(b"unreviewed-tool");
    assert!(register(&route, unpinned).is_err());
    route.credential_ids.clear();
    assert!(register(&route, spec).is_err());
}
