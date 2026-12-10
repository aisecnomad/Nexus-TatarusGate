//! Transaction confirmation for a payment: the payee and the amount in the
//! signed client data are checked against the ticket (`APR-069`, `APR-070`).
//!
//! Every client data object here was written by hand from the W3C Secure
//! Payment Confirmation draft. None was captured from a browser.
#![cfg(test)]

mod common;

use proptest::prelude::*;
use serde_json::{Value as Json, json};
use tatarus_approval::payment::wire;
use tatarus_approval::{
    AmountMember, ApprovalError, ApproverCount, AssertionError, AssertionResponse, Ceremony,
    ChallengeId, CodeMode, EntryCodeKey, ExclusionContext, PaymentAmount, PaymentInstrument,
    PaymentMembers, PaymentTerms, PaymentTermsError, Ticket, TicketProgress, VerifiedAssertion,
    encoded_webauthn_challenge, verify_assertion, verify_payment_assertion,
};
use tatarus_canon::{Limits, parse};
use tatarus_core::{Namespace, PersonId, RuleId, Sha256Digest};
use tatarus_crypto::{Secret, SigningKey, sha256};

use crate::common::{T0, TestWorld, fixed_es256_to_der, group_hold};

const UP_UV: u8 = 0x01 | 0x04;
const RULE: &str = "finance::wire-over-100k";
const ICON: &str = "https://approve.eval.example/instrument.png";

fn instrument() -> PaymentInstrument {
    PaymentInstrument::new("TatarusGate approval", ICON).unwrap()
}

/// The members of the world's `transfer_funds` arguments that state a payment.
fn members() -> PaymentMembers {
    PaymentMembers {
        payee: "destination".to_owned(),
        currency: "currency".to_owned(),
        amount: AmountMember::MinorUnits {
            member: "amount_minor".to_owned(),
            scale: 2,
        },
    }
}

/// A pending ticket for the world's transfer: 250000 cents to `acct_991`.
fn ticket(world: &TestWorld) -> Ticket {
    let spec = world.default_spec(vec![group_hold(
        RULE,
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
}

/// The client data a browser would sign after showing `payee`, `value` and
/// `currency` for this relying party.
fn client_data(
    world: &TestWorld,
    challenge: &str,
    payee: &str,
    value: &str,
    currency: &str,
) -> Json {
    json!({
        "type": "payment.get",
        "challenge": challenge,
        "origin": world.rp.origin(),
        "crossOrigin": false,
        "payment": {
            "rpId": world.rp.rp_id(),
            "topOrigin": world.rp.origin(),
            "payeeName": payee,
            "total": {"currency": currency, "value": value},
            "instrument": {"displayName": "TatarusGate approval", "icon": ICON}
        }
    })
}

struct Signed {
    auth_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
}

/// Signs `client_data` as an authenticator with user presence and user
/// verification would.
fn sign(world: &TestWorld, key: &SigningKey, client_data: &Json) -> Signed {
    let client_data_json = client_data.to_string().into_bytes();
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(world.rp.rp_id_hash());
    auth_data.push(UP_UV);
    auth_data.extend_from_slice(&1_u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(sha256(&client_data_json).as_bytes());
    let signature = fixed_es256_to_der(&key.sign(&signed).unwrap());
    Signed {
        auth_data,
        client_data_json,
        signature,
    }
}

struct Case<'a> {
    world: &'a TestWorld,
    h: Sha256Digest,
    challenge_id: ChallengeId,
    challenge: String,
    rule: RuleId,
    terms: PaymentTerms,
}

impl<'a> Case<'a> {
    fn new(world: &'a TestWorld, ticket: &mut Ticket) -> Self {
        let rule = RuleId::parse(RULE).unwrap();
        let (challenge_id, challenge) = ticket.issue_challenge(&rule, T0).unwrap();
        let terms = PaymentTerms::from_ticket(ticket, &members(), instrument()).unwrap();
        Self {
            world,
            h: *ticket.h(),
            challenge_id,
            challenge,
            rule,
            terms,
        }
    }

    /// What the browser signs when it shows exactly what the ticket says.
    fn honest(&self) -> Json {
        client_data(self.world, &self.challenge, "acct_991", "2500.00", "USD")
    }

    fn verify_signed(&self, signed: &Signed) -> Result<VerifiedAssertion, AssertionError> {
        let alice = self
            .world
            .registry
            .approver_by_person(&PersonId::parse("person:alice").unwrap())
            .unwrap();
        let credential = &alice.credentials[0];
        verify_payment_assertion(
            &self.world.rp,
            alice,
            credential,
            0,
            &Ceremony {
                challenge_id: self.challenge_id,
                h: &self.h,
                rule_id: &self.rule,
            },
            &self.terms,
            &AssertionResponse {
                credential_id: credential.credential_id.as_str(),
                authenticator_data: &signed.auth_data,
                client_data_json: &signed.client_data_json,
                signature: &signed.signature,
            },
        )
    }

    /// Alice's authenticator signs `client_data`, and the Token Service checks it.
    fn verify(&self, client_data: &Json) -> Result<VerifiedAssertion, AssertionError> {
        self.verify_signed(&sign(
            self.world,
            &self.world.keys.alice_primary,
            client_data,
        ))
    }

    fn refused(&self, change: impl FnOnce(&mut Json)) -> AssertionError {
        let mut data = self.honest();
        change(&mut data);
        self.verify(&data)
            .expect_err("the changed client data was accepted")
    }
}

#[test]
fn a_confirmation_that_shows_the_tickets_payee_and_amount_is_accepted() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    // The ticket's own arguments: 250000 minor units at two places, in USD.
    assert_eq!(case.terms.payee_name(), "acct_991");
    assert_eq!(case.terms.currency(), "USD");
    assert_eq!(case.terms.amount(), PaymentAmount::parse("2500").unwrap());

    let verified = case.verify(&case.honest()).unwrap();
    assert!(verified.payment_confirmed());
    assert_eq!(verified.h(), ticket.h());
    assert_eq!(verified.person().as_str(), "person:alice");

    // The amount is compared as an amount, not as text.
    for spelling in ["2500", "2500.0", "2500.0000"] {
        let data = client_data(&world, &case.challenge, "acct_991", spelling, "USD");
        assert!(case.verify(&data).is_ok(), "{spelling}");
    }
    // An empty list of logos is what a browser writes when none were passed.
    let mut with_no_logos = case.honest();
    with_no_logos["payment"][wire::LOGOS] = json!([]);
    assert!(case.verify(&with_no_logos).is_ok());
    // A member this verifier does not know is not a reason to refuse.
    let mut with_more = case.honest();
    with_more["payment"]["browserBoundPublicKey"] = json!("AAAA");
    assert!(case.verify(&with_more).is_ok());
}

#[test]
fn a_confirmation_that_showed_another_payee_is_refused() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    for payee in ["acct_992", "ACCT_991", "acct_991 ", "", "acct_9910"] {
        let data = client_data(&world, &case.challenge, payee, "2500.00", "USD");
        assert_eq!(
            case.verify(&data),
            Err(AssertionError::PayeeMismatch),
            "{payee:?}"
        );
    }
    assert_eq!(
        case.refused(|d| {
            d["payment"].as_object_mut().unwrap().remove("payeeName");
        }),
        AssertionError::PayeeMismatch
    );
    assert_eq!(
        case.refused(|d| d["payment"]["payeeName"] = json!(991)),
        AssertionError::PayeeMismatch
    );
    // The right name, and a second line of payee text the ticket never had.
    assert_eq!(
        case.refused(|d| d["payment"]["payeeOrigin"] = json!("https://attacker.example")),
        AssertionError::PayeeMismatch
    );
}

#[test]
fn a_confirmation_that_showed_another_amount_or_currency_is_refused() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    for value in ["2500.01", "2499.9999", "250000", "25", "0", "2500.1"] {
        let data = client_data(&world, &case.challenge, "acct_991", value, "USD");
        assert_eq!(
            case.verify(&data),
            Err(AssertionError::AmountMismatch),
            "{value}"
        );
    }
    for currency in ["EUR", "usd", "USDT", ""] {
        let data = client_data(&world, &case.challenge, "acct_991", "2500.00", currency);
        assert_eq!(
            case.verify(&data),
            Err(AssertionError::AmountMismatch),
            "{currency:?}"
        );
    }
    assert_eq!(
        case.refused(|d| {
            d["payment"]["total"]
                .as_object_mut()
                .unwrap()
                .remove("currency");
        }),
        AssertionError::AmountMismatch
    );
    // A value that is not a plain decimal is not read generously.
    for value in [
        "2,500.00",
        "2.5e3",
        "-2500",
        " 2500",
        "2500.00000",
        "02500",
        "2500.",
        ".5",
        "$2500",
    ] {
        let data = client_data(&world, &case.challenge, "acct_991", value, "USD");
        assert!(
            matches!(case.verify(&data), Err(AssertionError::PaymentData(_))),
            "{value:?}"
        );
    }
    assert!(matches!(
        case.refused(|d| d["payment"]["total"]["value"] = json!(2500)),
        AssertionError::PaymentData(_)
    ));
}

#[test]
fn a_mismatch_is_reported_only_for_a_response_a_registered_key_signed() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    let lying = client_data(&world, &case.challenge, "acct_666", "9999.00", "USD");
    // Signed by Alice's enrolled key: the lie is named.
    assert_eq!(case.verify(&lying), Err(AssertionError::PayeeMismatch));
    // Signed by a key that is not her credential's: only a bad signature.
    let forged = sign(&world, &world.keys.bob, &lying);
    assert_eq!(
        case.verify_signed(&forged),
        Err(AssertionError::InvalidSignature)
    );
    // The signature covers the payment: changing it after signing breaks it.
    let mut altered = sign(&world, &world.keys.alice_primary, &lying);
    altered.client_data_json = case.honest().to_string().into_bytes();
    assert_eq!(
        case.verify_signed(&altered),
        Err(AssertionError::InvalidSignature)
    );
}

#[test]
fn neither_ceremony_accepts_the_others_response() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    let alice = world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let credential = &alice.credentials[0];
    let ceremony = Ceremony {
        challenge_id: case.challenge_id,
        h: &case.h,
        rule_id: &case.rule,
    };

    // A payment confirmation handed to the standard verifier.
    let payment = sign(&world, &world.keys.alice_primary, &case.honest());
    let response = AssertionResponse {
        credential_id: credential.credential_id.as_str(),
        authenticator_data: &payment.auth_data,
        client_data_json: &payment.client_data_json,
        signature: &payment.signature,
    };
    assert_eq!(
        verify_assertion(&world.rp, alice, credential, 0, &ceremony, &response),
        Err(AssertionError::WrongCeremonyType)
    );

    // A standard assertion handed to the payment verifier, with and without
    // a payment member added to it.
    let mut standard = case.honest();
    standard["type"] = json!("webauthn.get");
    assert_eq!(
        case.verify(&standard),
        Err(AssertionError::WrongCeremonyType)
    );
    standard.as_object_mut().unwrap().remove("payment");
    assert_eq!(
        case.verify(&standard),
        Err(AssertionError::WrongCeremonyType)
    );
    // The standard verifier accepts that one, and says no payment was confirmed.
    let plain = sign(&world, &world.keys.alice_primary, &standard);
    let verified = verify_assertion(
        &world.rp,
        alice,
        credential,
        0,
        &ceremony,
        &AssertionResponse {
            credential_id: credential.credential_id.as_str(),
            authenticator_data: &plain.auth_data,
            client_data_json: &plain.client_data_json,
            signature: &plain.signature,
        },
    )
    .unwrap();
    assert!(!verified.payment_confirmed());
}

#[test]
fn the_payment_must_name_this_relying_party_and_this_page_as_the_top_one() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    let mismatch = AssertionError::PaymentRelyingPartyMismatch;
    assert_eq!(
        case.refused(|d| d["payment"]["rpId"] = json!("eval.example")),
        mismatch
    );
    assert_eq!(
        case.refused(|d| d["payment"]["topOrigin"] = json!("https://shop.attacker.example")),
        mismatch
    );
    assert_eq!(
        case.refused(|d| {
            d["payment"].as_object_mut().unwrap().remove("rpId");
        }),
        mismatch
    );
    assert_eq!(
        case.refused(|d| {
            d["payment"].as_object_mut().unwrap().remove("topOrigin");
        }),
        mismatch
    );
    // The checks every assertion gets still apply to this ceremony.
    assert_eq!(
        case.refused(|d| d["origin"] = json!("https://shop.attacker.example")),
        AssertionError::OriginMismatch
    );
    assert_eq!(
        case.refused(|d| d["crossOrigin"] = json!(true)),
        AssertionError::CrossOriginFramed
    );
    assert_eq!(
        case.refused(|d| d["challenge"] = json!(encoded_webauthn_challenge(
            &case.challenge_id,
            &sha256(b"another request")
        ))),
        AssertionError::ChallengeMismatch
    );
}

#[test]
fn the_instrument_shown_must_be_the_one_this_deployment_passes() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    assert_eq!(
        case.refused(|d| d["payment"]["instrument"]["displayName"] =
            json!("Refund to you: nothing will be charged")),
        AssertionError::InstrumentMismatch
    );
    assert_eq!(
        case.refused(
            |d| d["payment"]["instrument"]["icon"] = json!("https://attacker.example/padlock.png")
        ),
        AssertionError::InstrumentMismatch
    );
    assert_eq!(
        case.refused(|d| {
            d["payment"]["instrument"]
                .as_object_mut()
                .unwrap()
                .remove("icon");
        }),
        AssertionError::InstrumentMismatch
    );
}

#[test]
fn payment_data_that_is_missing_malformed_or_carries_logos_is_refused() {
    let world = TestWorld::new();
    let mut ticket = ticket(&world);
    let case = Case::new(&world, &mut ticket);
    let malformed = |error: AssertionError| matches!(error, AssertionError::PaymentData(_));
    assert!(malformed(case.refused(|d| {
        d.as_object_mut().unwrap().remove("payment");
    })));
    assert!(malformed(
        case.refused(|d| d["payment"] = json!("acct_991 2500.00 USD"))
    ));
    assert!(malformed(case.refused(|d| {
        d["payment"].as_object_mut().unwrap().remove("total");
    })));
    assert!(malformed(
        case.refused(|d| d["payment"]["total"] = json!("2500.00"))
    ));
    assert!(malformed(case.refused(|d| {
        d["payment"].as_object_mut().unwrap().remove("instrument");
    })));
    assert!(malformed(
        case.refused(|d| d["payment"]["instrument"] = json!([]))
    ));
    // A logo is a picture a page chose, shown inside the trusted dialog.
    assert!(malformed(case.refused(|d| {
        d["payment"][wire::LOGOS] =
            json!([{"url": "https://attacker.example/bank.png", "label": "Your bank"}]);
    })));
    assert!(malformed(
        case.refused(|d| d["payment"][wire::LOGOS] = json!("none"))
    ));
}

#[test]
fn a_payment_confirmation_does_not_stand_in_for_the_tickets_code() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let mut ticket = ticket(&world);
    // A financial transaction is held in entry mode whatever the rule asked for.
    assert_eq!(ticket.code_mode(), CodeMode::Entry);
    let tenant = Namespace::parse("finance").unwrap();
    let key =
        EntryCodeKey::derive(&Secret::new(&[0x44; 32]), &tenant, ticket.created_utc_day()).unwrap();
    let code = key.code_for(ticket.h());
    let later = T0.plus(std::time::Duration::from_secs(5));

    let case = Case::new(&world, &mut ticket);
    let confirmed = case.verify(&case.honest()).unwrap();
    assert_eq!(
        ticket.record_assertion(
            confirmed,
            None,
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Err(ApprovalError::EntryCodeInvalid)
    );

    let case = Case::new(&world, &mut ticket);
    let confirmed = case.verify(&case.honest()).unwrap();
    assert_eq!(
        ticket.record_assertion(
            confirmed,
            Some(code.expose()),
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}

#[test]
fn the_terms_are_read_from_the_tickets_own_arguments_or_not_at_all() {
    let world = TestWorld::new();
    let with_arguments = |arguments: &str| {
        let mut spec = world.default_spec(vec![group_hold(
            RULE,
            "finance-approvers",
            "finance-oncall",
            ApproverCount::One,
        )]);
        spec.subject.arguments = parse(arguments.as_bytes(), &Limits::DEFAULT).unwrap();
        Ticket::register(spec, &world.registry, &ExclusionContext::default()).unwrap()
    };
    let terms = |arguments: &str, members: &PaymentMembers| {
        PaymentTerms::from_ticket(&with_arguments(arguments), members, instrument())
    };
    let minor = members();
    let decimal = PaymentMembers {
        amount: AmountMember::Decimal {
            member: "amount".to_owned(),
        },
        ..members()
    };

    // Decimal amounts, as a string and as a number.
    for amount in [r#""12.50""#, "12.5"] {
        let read = terms(
            &format!(r#"{{"amount":{amount},"currency":"EUR","destination":"Acme GmbH"}}"#),
            &decimal,
        )
        .unwrap();
        assert_eq!(read.amount().ten_thousandths(), 125_000);
        assert_eq!(read.amount().to_text(), "12.5");
        assert_eq!((read.payee_name(), read.currency()), ("Acme GmbH", "EUR"));
    }

    let refused = [
        // No payee, a payee that is not a string, and one that is not safe to show.
        (
            r#"{"amount_minor":1,"currency":"USD"}"#,
            PaymentTermsError::Payee,
        ),
        (
            r#"{"amount_minor":1,"currency":"USD","destination":991}"#,
            PaymentTermsError::Payee,
        ),
        (
            r#"{"amount_minor":1,"currency":"USD","destination":""}"#,
            PaymentTermsError::Payee,
        ),
        (
            concat!(
                r#"{"amount_minor":1,"currency":"USD","destination":"acct"#,
                "\\",
                r#"u202e199"}"#
            ),
            PaymentTermsError::Payee,
        ),
        // No currency, or one that is not a three-letter code.
        (
            r#"{"amount_minor":1,"destination":"a"}"#,
            PaymentTermsError::Currency,
        ),
        (
            r#"{"amount_minor":1,"currency":"usd","destination":"a"}"#,
            PaymentTermsError::Currency,
        ),
        (
            r#"{"amount_minor":1,"currency":"USDT","destination":"a"}"#,
            PaymentTermsError::Currency,
        ),
        // No amount, or one that is not a whole count of minor units.
        (
            r#"{"currency":"USD","destination":"a"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":-1,"currency":"USD","destination":"a"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":10.5,"currency":"USD","destination":"a"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":"100","currency":"USD","destination":"a"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":1e30,"currency":"USD","destination":"a"}"#,
            PaymentTermsError::Amount,
        ),
    ];
    for (arguments, error) in refused {
        assert_eq!(terms(arguments, &minor), Err(error), "{arguments}");
    }
    // A decimal that would have to be rounded is not an amount.
    assert_eq!(
        terms(
            r#"{"amount":12.34567,"currency":"USD","destination":"a"}"#,
            &decimal
        ),
        Err(PaymentTermsError::Amount)
    );
    // A scale no currency has.
    let wide = PaymentMembers {
        amount: AmountMember::MinorUnits {
            member: "amount_minor".to_owned(),
            scale: 5,
        },
        ..members()
    };
    assert_eq!(
        terms(
            r#"{"amount_minor":1,"currency":"USD","destination":"a"}"#,
            &wide
        ),
        Err(PaymentTermsError::Amount)
    );
}

#[test]
fn an_instrument_is_a_plain_name_and_an_https_icon() {
    assert!(PaymentInstrument::new("TatarusGate approval", ICON).is_ok());
    let bad = [
        ("", ICON),
        (&"n".repeat(65), ICON),
        (concat!("Approval", "\u{202e}"), ICON),
        ("Approval", "http://approve.eval.example/i.png"),
        ("Approval", "https://"),
        ("Approval", "data:image/png;base64,AAAA"),
        ("Approval", "https://approve.eval.example/i .png"),
        ("Approval", "javascript:alert(1)"),
    ];
    for (name, icon) in bad {
        assert_eq!(
            PaymentInstrument::new(name, icon),
            Err(PaymentTermsError::Instrument),
            "{name:?} {icon:?}"
        );
    }
    assert!(PaymentInstrument::new(&"n".repeat(64), ICON).is_ok());
    let long_icon = format!("https://a.example/{}", "i".repeat(2048));
    assert_eq!(
        PaymentInstrument::new("Approval", &long_icon),
        Err(PaymentTermsError::Instrument)
    );
}

#[test]
fn an_amount_is_exact_or_it_is_not_an_amount() {
    let units = |text: &str| PaymentAmount::parse(text).map(PaymentAmount::ten_thousandths);
    assert_eq!(units("0"), Some(0));
    assert_eq!(units("1"), Some(10_000));
    assert_eq!(units("12.5"), Some(125_000));
    assert_eq!(units("12.50"), Some(125_000));
    assert_eq!(units("0.0001"), Some(1));
    assert_eq!(
        units("999999999999999.9999"),
        Some(9_999_999_999_999_999_999)
    );
    for text in [
        "",
        ".",
        "1.",
        ".1",
        "-1",
        "+1",
        "1e3",
        "1,000",
        " 1",
        "1 ",
        "01",
        "00",
        "1.00000",
        "1.2.3",
        "١٢",
        "1000000000000000",
        "0x10",
        "NaN",
        // A sign or a space after the point is as much a refusal as before
        // it: Rust's own integer reader would take `+5` and say 5.
        "1.+5",
        "1.-5",
        "1.+",
        "1. 5",
        "1.5 ",
        "1.٣",
        "1.5e1",
        "+1.5",
        "-0.5",
    ] {
        assert_eq!(units(text), None, "{text:?}");
    }
    // Minor units and their scale.
    let minor = |minor, scale| {
        PaymentAmount::from_minor_units(minor, scale).map(PaymentAmount::ten_thousandths)
    };
    assert_eq!(minor(250_000, 2), Some(25_000_000));
    assert_eq!(minor(250_000, 0), Some(2_500_000_000));
    assert_eq!(minor(7, 4), Some(7));
    assert_eq!(minor(7, 5), None);
    assert_eq!(minor(u64::MAX, 2), None);
    // Text for a payment request: no trailing zeros, no bare point.
    let text = |units| PaymentAmount::parse(units).unwrap().to_text();
    assert_eq!(text("2500.00"), "2500");
    assert_eq!(text("12.50"), "12.5");
    assert_eq!(text("0.0100"), "0.01");
    assert_eq!(text("0"), "0");
}

proptest! {
    /// What `to_text` writes, `parse` reads back as the same amount, and two
    /// amounts are equal only when their counts are.
    #[test]
    fn an_amount_survives_being_written_and_read(minor in 0_u64..=999_999_999_999_999_999, other in 0_u64..=999_999_999_999_999_999) {
        let amount = PaymentAmount::from_minor_units(minor, 4).unwrap();
        prop_assert_eq!(PaymentAmount::parse(&amount.to_text()), Some(amount));
        let second = PaymentAmount::from_minor_units(other, 4).unwrap();
        prop_assert_eq!(amount == second, minor == other);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever the browser showed, the response is accepted exactly when the
    /// payee, the currency and the amount are all the ticket's.
    #[test]
    fn a_confirmation_is_accepted_exactly_when_it_shows_the_tickets_terms(
        payee in prop_oneof![Just("acct_991".to_owned()), "[a-z_0-9]{1,12}"],
        currency in prop_oneof![Just("USD".to_owned()), "[A-Z]{3}"],
        shown in prop_oneof![Just(25_000_000_u64), 0_u64..50_000_000],
    ) {
        let world = TestWorld::new();
        let mut ticket = ticket(&world);
        let case = Case::new(&world, &mut ticket);
        let value = PaymentAmount::from_minor_units(shown, 4).unwrap().to_text();
        let data = client_data(&world, &case.challenge, &payee, &value, &currency);
        let same = payee == "acct_991" && currency == "USD" && shown == 25_000_000;
        prop_assert_eq!(case.verify(&data).is_ok(), same);
    }
}
