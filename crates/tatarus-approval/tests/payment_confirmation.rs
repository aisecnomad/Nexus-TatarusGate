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
    ChallengeId, CodeMode, CurrencyExponents, EntryCodeKey, ExclusionContext,
    MAX_WRONG_CODE_ATTEMPTS, PaymentAmount, PaymentInstrument, PaymentMembers, PaymentPolicy,
    PaymentTerms, PaymentTermsError, Ticket, TicketProgress, TicketState, VerifiedAssertion,
    encoded_webauthn_challenge, verify_assertion, verify_payment_assertion,
};
use tatarus_canon::{Limits, parse};
use tatarus_core::{Namespace, PersonId, Reason, RuleId, Sha256Digest, TicketId};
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
            exponents: exponents(),
        },
    }
}

/// The currencies the world's transfer tool takes, and how its backend counts each.
fn exponents() -> CurrencyExponents {
    CurrencyExponents::new(&[("USD", 2), ("EUR", 2), ("JPY", 0), ("KWD", 3)]).unwrap()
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
    // A number of decimal places no amount has cannot be listed.
    assert_eq!(
        CurrencyExponents::new(&[("USD", 5)]),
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
        // An icon that reads as this origin and is fetched from another host:
        // the part before an `@` is a user name, and a browser may read a
        // backslash as a slash.
        (
            "Approval",
            "https://approve.eval.example@attacker.example/i.png",
        ),
        (
            "Approval",
            "https://approve.eval.example\\@attacker.example/i.png",
        ),
        (
            "Approval",
            "https://attacker.example\\.approve.eval.example/i.png",
        ),
        ("Approval", "https://user:pass@approve.eval.example/i.png"),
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
fn an_amount_that_could_not_be_read_back_is_not_made() {
    // Fifteen integer digits is the most `parse` reads, so it is the most any
    // amount has, however it was made, and the text of an amount reads back.
    let biggest = PaymentAmount::parse("999999999999999.9999").unwrap();
    assert_eq!(PaymentAmount::parse(&biggest.to_text()), Some(biggest));
    assert_eq!(
        PaymentAmount::from_minor_units(999_999_999_999_999, 0),
        PaymentAmount::parse("999999999999999")
    );
    for minor in [1_000_000_000_000_000_u64, u64::MAX / 10_000, u64::MAX] {
        assert_eq!(PaymentAmount::from_minor_units(minor, 0), None, "{minor}");
    }
    assert_eq!(
        PaymentAmount::from_minor_units(10_u64.pow(15), 4)
            .map(PaymentAmount::to_text)
            .as_deref(),
        Some("100000000000")
    );
    assert_eq!(PaymentAmount::from_minor_units(1, 5), None);
    assert_eq!(PaymentAmount::parse("1000000000000000"), None);
    // The same through the arguments of a ticket.
    let world = TestWorld::new();
    // As a JSON number the most that reads is 14 integer digits (a limit of
    // the number reader, which refuses more rather than round); as text, 15.
    for (amount, readable) in [
        ("99999999999999", true),
        (r#""999999999999999""#, true),
        ("999999999999999", false),
        ("1000000000000000", false),
        (r#""1000000000000000""#, false),
        (r#""18446744073709551615""#, false),
    ] {
        let arguments =
            format!(r#"{{"amount":{amount},"currency":"USD","destination":"acct_991"}}"#);
        let held = register(&world, 1, &arguments, PaymentPolicy::NotRequired).unwrap();
        let decimal = PaymentMembers {
            amount: AmountMember::Decimal {
                member: "amount".to_owned(),
            },
            ..members()
        };
        let terms = PaymentTerms::from_ticket(&held, &decimal, instrument());
        assert_eq!(terms.is_ok(), readable, "{amount}");
        if let Ok(terms) = terms {
            assert_eq!(
                PaymentAmount::parse(&terms.amount().to_text()),
                Some(terms.amount())
            );
        } else {
            assert_eq!(terms.map(|_| ()), Err(PaymentTermsError::Amount));
        }
    }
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

// ------------------------------------------- who may skip the dialog (`APR-070`)

const ARGUMENTS: &str = r#"{"amount_minor":250000,"currency":"USD","destination":"acct_991"}"#;
const OTHER_ARGUMENTS: &str =
    r#"{"amount_minor":9900000,"currency":"USD","destination":"acct_evil"}"#;

/// The policy of a ticket that takes only the browser's payment dialog.
fn required() -> PaymentPolicy {
    PaymentPolicy::Required {
        members: members(),
        instrument: instrument(),
    }
}

/// A registration of the world's transfer for `arguments` under `policy`.
fn register(
    world: &TestWorld,
    id: u8,
    arguments: &str,
    policy: PaymentPolicy,
) -> Result<Ticket, ApprovalError> {
    let mut spec = world.default_spec(vec![group_hold(
        RULE,
        "finance-approvers",
        "finance-oncall",
        ApproverCount::One,
    )]);
    spec.ticket_id = TicketId::from_random([id; 16]);
    spec.subject.arguments = parse(arguments.as_bytes(), &Limits::DEFAULT).unwrap();
    spec.payment = policy;
    Ticket::register(spec, &world.registry, &ExclusionContext::default())
}

/// What the Token Service makes of a response to the standard ceremony: the
/// browser showed its own page and no payment dialog.
fn standard(case: &Case) -> VerifiedAssertion {
    let mut data = case.honest();
    data["type"] = json!("webauthn.get");
    data.as_object_mut().unwrap().remove("payment");
    let signed = sign(case.world, &case.world.keys.alice_primary, &data);
    let alice = case
        .world
        .registry
        .approver_by_person(&PersonId::parse("person:alice").unwrap())
        .unwrap();
    let credential = &alice.credentials[0];
    verify_assertion(
        &case.world.rp,
        alice,
        credential,
        0,
        &Ceremony {
            challenge_id: case.challenge_id,
            h: &case.h,
            rule_id: &case.rule,
        },
        &AssertionResponse {
            credential_id: credential.credential_id.as_str(),
            authenticator_data: &signed.auth_data,
            client_data_json: &signed.client_data_json,
            signature: &signed.signature,
        },
    )
    .unwrap()
}

#[test]
fn a_ticket_that_requires_the_dialog_takes_only_a_confirmation_of_its_own_terms() {
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let mut held = register(&world, 1, ARGUMENTS, required()).unwrap();
    // The terms are the ticket's own, read from its arguments when it was registered.
    let own = held.required_payment_terms().unwrap().clone();
    assert_eq!(own.h(), held.h());
    assert_eq!((own.payee_name(), own.currency()), ("acct_991", "USD"));
    assert_eq!(own.amount().to_text(), "2500");
    // A ticket that did not ask for it has none.
    assert!(ticket(&world).required_payment_terms().is_none());

    let key = EntryCodeKey::derive(
        &Secret::new(&[0x44; 32]),
        &Namespace::parse("finance").unwrap(),
        held.created_utc_day(),
    )
    .unwrap();
    let right = key.code_for(held.h()).expose().to_owned();
    let later = T0.plus(std::time::Duration::from_secs(5));

    // The standard ceremony, signed by a registered key and with the right
    // code, is not what the ticket asked for. That does not depend on the
    // code, and it does not count against the ticket however often a page
    // runs the wrong ceremony.
    for attempt in 0..=u32::from(MAX_WRONG_CODE_ATTEMPTS) {
        let case = Case::new(&world, &mut held);
        let plain = standard(&case);
        assert!(!plain.payment_confirmed());
        assert_eq!(plain.payment(), None);
        let code = if attempt % 2 == 0 {
            right.as_str()
        } else {
            "ZZZZZZZZ"
        };
        assert_eq!(
            held.record_assertion(
                plain,
                Some(code),
                Some(&key),
                &world.registry,
                &exclusions,
                later
            ),
            Err(ApprovalError::PaymentConfirmationRequired)
        );
        assert_eq!(held.wrong_code_attempts(), 0);
        assert_eq!(held.state(), &TicketState::Pending);
    }

    // A confirmation that checked other terms for the same request: the
    // instrument the dialog named is not the one the ticket requires.
    let case = Case::new(&world, &mut held);
    let other_instrument = PaymentInstrument::new("Another approval", ICON).unwrap();
    let case = Case {
        terms: PaymentTerms::from_ticket(&held, &members(), other_instrument).unwrap(),
        ..case
    };
    let mut data = case.honest();
    data["payment"]["instrument"]["displayName"] = json!("Another approval");
    let confirmed = case.verify(&data).unwrap();
    assert!(confirmed.payment_confirmed());
    assert_ne!(confirmed.payment(), Some(&own));
    assert_eq!(
        held.record_assertion(
            confirmed,
            Some(&right),
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Err(ApprovalError::PaymentConfirmationRequired)
    );
    assert_eq!(held.wrong_code_attempts(), 0);

    // A confirmation of the ticket's own terms passes that gate and is then held
    // to the code like any other approval: the dialog does not stand in for it.
    let case = Case::new(&world, &mut held);
    let confirmed = case.verify(&case.honest()).unwrap();
    assert_eq!(confirmed.payment(), Some(&own));
    assert_eq!(
        held.record_assertion(
            confirmed,
            Some("ZZZZZZZZ"),
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Err(ApprovalError::EntryCodeInvalid)
    );
    assert_eq!(held.wrong_code_attempts(), 1);
    // One challenge, first answered by the standard ceremony and then by the
    // dialog: the refusal did not use the challenge up, so the approver who
    // got the wrong ceremony can go on with the right one.
    let case = Case::new(&world, &mut held);
    let plain = standard(&case);
    assert_eq!(
        held.record_assertion(
            plain,
            Some(&right),
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Err(ApprovalError::PaymentConfirmationRequired)
    );
    let confirmed = case.verify(&case.honest()).unwrap();
    assert_eq!(
        held.record_assertion(
            confirmed,
            Some(&right),
            Some(&key),
            &world.registry,
            &exclusions,
            later
        ),
        Ok(TicketProgress::AllRulesApproved)
    );
}

#[test]
fn a_ticket_that_does_not_require_the_dialog_takes_either_ceremony() {
    // `APR-077`: where a browser has no dialog the standard ceremony runs. The
    // price is that a page which lies can choose it; the entry code from the
    // independent notice is what holds then (see the module documentation).
    assert_eq!(PaymentPolicy::default(), PaymentPolicy::NotRequired);
    let world = TestWorld::new();
    let exclusions = ExclusionContext::default();
    let later = T0.plus(std::time::Duration::from_secs(5));
    for confirmed in [false, true] {
        let mut held = register(&world, 1, ARGUMENTS, PaymentPolicy::NotRequired).unwrap();
        assert!(held.required_payment_terms().is_none());
        let key = EntryCodeKey::derive(
            &Secret::new(&[0x44; 32]),
            &Namespace::parse("finance").unwrap(),
            held.created_utc_day(),
        )
        .unwrap();
        let code = key.code_for(held.h()).expose().to_owned();
        let case = Case::new(&world, &mut held);
        let verified = if confirmed {
            case.verify(&case.honest()).unwrap()
        } else {
            standard(&case)
        };
        assert_eq!(verified.payment_confirmed(), confirmed);
        assert_eq!(
            held.record_assertion(
                verified,
                Some(&code),
                Some(&key),
                &world.registry,
                &exclusions,
                later
            ),
            Ok(TicketProgress::AllRulesApproved)
        );
    }
}

#[test]
fn a_ticket_that_requires_the_dialog_is_not_registered_when_its_payment_cannot_be_read() {
    let world = TestWorld::new();
    let long_payee = "p".repeat(129);
    let too_long =
        format!(r#"{{"amount_minor":250000,"currency":"USD","destination":"{long_payee}"}}"#);
    let cases: [(&str, PaymentTermsError); 11] = [
        // No payee, and a payee that is not plain text.
        (
            r#"{"amount_minor":250000,"currency":"USD"}"#,
            PaymentTermsError::Payee,
        ),
        (
            r#"{"amount_minor":250000,"currency":"USD","destination":"  "}"#,
            PaymentTermsError::Payee,
        ),
        (
            concat!(
                r#"{"amount_minor":250000,"currency":"USD","destination":"acct"#,
                "\\",
                r#"u202e199"}"#
            ),
            PaymentTermsError::Payee,
        ),
        (&too_long, PaymentTermsError::Payee),
        // A currency that is not a capital three-letter code, and one the tool does not take.
        (
            r#"{"amount_minor":250000,"currency":"usd","destination":"acct_991"}"#,
            PaymentTermsError::Currency,
        ),
        (
            r#"{"amount_minor":250000,"currency":"CHF","destination":"acct_991"}"#,
            PaymentTermsError::Currency,
        ),
        (
            r#"{"amount_minor":250000,"destination":"acct_991"}"#,
            PaymentTermsError::Currency,
        ),
        // An amount that is not whole minor units, is negative or is missing.
        (
            r#"{"amount_minor":10.5,"currency":"USD","destination":"acct_991"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":-1,"currency":"USD","destination":"acct_991"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"amount_minor":"250000","currency":"USD","destination":"acct_991"}"#,
            PaymentTermsError::Amount,
        ),
        (
            r#"{"currency":"USD","destination":"acct_991"}"#,
            PaymentTermsError::Amount,
        ),
    ];
    for (arguments, error) in cases {
        // The agent chose these arguments. If an unreadable payment let the
        // page fall back to the standard ceremony, choosing them would be
        // choosing to skip the dialog.
        let refused = register(&world, 1, arguments, required()).map(|_| ());
        assert_eq!(
            refused,
            Err(ApprovalError::PaymentTerms(error)),
            "{arguments}"
        );
        // The same arguments register where the dialog is not required.
        assert!(
            register(&world, 1, arguments, PaymentPolicy::NotRequired).is_ok(),
            "{arguments}"
        );
    }
    assert!(register(&world, 1, ARGUMENTS, required()).is_ok());
    // What a refused registration and a refused approval tell a caller.
    assert_eq!(
        ApprovalError::PaymentConfirmationRequired.reason(),
        Reason::ApprovalRequired
    );
    assert_eq!(
        ApprovalError::PaymentTerms(PaymentTermsError::Payee).reason(),
        Reason::PolicyError
    );
    let shown = format!("{}", ApprovalError::PaymentTerms(PaymentTermsError::Payee));
    assert!(!shown.contains("acct"), "{shown}");
}

// ------------------------------------ terms are for one request only (`APR-070`)

#[test]
fn terms_read_from_another_request_are_not_confirmed() {
    let world = TestWorld::new();
    let mut a = register(&world, 1, ARGUMENTS, PaymentPolicy::NotRequired).unwrap();
    let mut b = register(&world, 2, OTHER_ARGUMENTS, PaymentPolicy::NotRequired).unwrap();
    assert_ne!(a.h(), b.h());
    let case_a = Case::new(&world, &mut a);
    let case_b = Case::new(&world, &mut b);
    assert_eq!(case_a.terms.h(), a.h());
    assert_eq!(case_b.terms.h(), b.h());
    // Control: each ceremony accepts the terms of its own request.
    assert!(case_a.verify(&case_a.honest()).is_ok());

    // B's terms in A's ceremony. The browser can be made to show B's payee and
    // amount, and to sign A's challenge: the signature then verifies against
    // terms that say nothing of the request being approved.
    let mixed = Case {
        terms: case_b.terms.clone(),
        ..case_a
    };
    let shown_b = client_data(&world, &mixed.challenge, "acct_evil", "99000.00", "USD");
    assert_eq!(
        mixed.verify(&shown_b),
        Err(AssertionError::PaymentTermsForAnotherRequest)
    );
    // Refused before anything signed is read, so the refusal is the same
    // whatever the browser sent.
    assert_eq!(
        mixed.verify(&mixed.honest()),
        Err(AssertionError::PaymentTermsForAnotherRequest)
    );
    assert_eq!(
        mixed.verify_signed(&Signed {
            auth_data: Vec::new(),
            client_data_json: Vec::new(),
            signature: Vec::new(),
        }),
        Err(AssertionError::PaymentTermsForAnotherRequest)
    );

    // And the other way: A's terms in B's ceremony.
    let a_terms = Case::new(&world, &mut a).terms;
    let mixed = Case {
        terms: a_terms,
        ..case_b
    };
    assert_eq!(
        mixed.verify(&client_data(
            &world,
            &mixed.challenge,
            "acct_991",
            "2500.00",
            "USD"
        )),
        Err(AssertionError::PaymentTermsForAnotherRequest)
    );
}

// ------------------------------------------------------- names (`APR-070`, F-04)

#[test]
fn a_name_is_plain_or_the_dialog_is_not_used_for_it() {
    // A payee is not an identity: it is text the agent chose. What can be
    // shown in the dialog and compared with what was signed is a plain name,
    // and anything the eye cannot tell from another name is not one.
    let accepted = |name: &str| PaymentInstrument::new(name, ICON).is_ok();
    let mut allowed = Vec::new();
    for code in 0..=0x0010_FFFF_u32 {
        let Some(c) = char::from_u32(code) else {
            continue;
        };
        // On its own and between two letters, so an edge position is not what is tested.
        let alone = accepted(&c.to_string());
        let inside = accepted(&format!("a{c}b"));
        // A space is the one character whose place matters: between words only.
        if c == ' ' {
            assert!(!alone && inside);
            continue;
        }
        assert_eq!(alone, inside, "{code:#x}");
        if alone {
            allowed.push(c);
        }
    }
    // Printable ASCII and the letters of the Latin-1 Supplement and Latin
    // Extended-A blocks, and nothing else; a space is allowed between words only.
    assert!(
        allowed.iter().all(|c| c.is_ascii_graphic()
            || (('\u{00C0}'..='\u{017F}').contains(c) && c.is_alphabetic()))
    );
    assert_eq!(allowed.iter().filter(|c| c.is_ascii_graphic()).count(), 94);
    assert!(allowed.len() < 94 + 192, "{}", allowed.len());
    for c in "AZaz09_-./:#&"
        .chars()
        .chain("\u{00C0}\u{00E9}\u{0141}\u{017F}".chars())
    {
        assert!(accepted(&c.to_string()), "{c:?}");
    }
    // Blank, invisible, joining and combining characters; spaces that are not
    // U+0020; the marks that reorder text; look-alikes from other scripts.
    for hostile in [
        "\u{00A0}",
        "\u{00AD}",
        "\u{034F}",
        "\u{061C}",
        "\u{115F}",
        "\u{1160}",
        "\u{1680}",
        "\u{17B4}",
        "\u{180E}",
        "\u{2000}",
        "\u{200A}",
        "\u{200B}",
        "\u{200C}",
        "\u{200D}",
        "\u{200E}",
        "\u{200F}",
        "\u{2028}",
        "\u{202A}",
        "\u{202E}",
        "\u{202F}",
        "\u{205F}",
        "\u{2060}",
        "\u{2066}",
        "\u{2069}",
        "\u{206A}",
        "\u{2800}",
        "\u{3000}",
        "\u{3164}",
        "\u{FE00}",
        "\u{FEFF}",
        "\u{FFA0}",
        "\u{E0020}",
        "\u{E0100}",
        "\u{0301}",
        "\u{0430}",
        "\u{03BF}",
        "\u{FF41}",
        "\u{05D0}",
        "\u{0627}",
        "\u{00D7}",
        "\u{00F7}",
        "\t",
        "\n",
        "\r",
        "\u{0000}",
        "\u{007F}",
        "\u{0085}",
    ] {
        for name in [
            hostile.to_owned(),
            format!("a{hostile}b"),
            format!("a{hostile}"),
            format!("{hostile}a"),
        ] {
            assert!(!accepted(&name), "{name:?}");
        }
    }
    // Spaces: one between words, never at an end and never twice.
    assert!(accepted("TatarusGate approval"));
    assert!(accepted("a b c"));
    for name in ["", " ", "  ", " a", "a ", "a  b", "a   b", " a b", "a b "] {
        assert!(!accepted(name), "{name:?}");
    }
    // The length is counted in characters, at the edge.
    assert!(accepted(&"n".repeat(64)) && !accepted(&"n".repeat(65)));
    assert!(accepted(&"\u{00E9}".repeat(64)) && !accepted(&"\u{00E9}".repeat(65)));
}

#[test]
fn a_payee_is_held_to_the_same_profile() {
    let world = TestWorld::new();
    let terms = |payee: &str| {
        let arguments = json!({
            "amount_minor": 250000, "currency": "USD", "destination": payee
        })
        .to_string();
        let held = register(&world, 1, &arguments, PaymentPolicy::NotRequired).unwrap();
        PaymentTerms::from_ticket(&held, &members(), instrument())
            .map(|t| t.payee_name().to_owned())
    };
    for good in [
        "acct_991",
        "Acme GmbH",
        "Zo\u{00EB} O'Brien",
        "\u{0141}\u{00F3}d\u{017A} sp. z o.o.",
        &"p".repeat(128),
    ] {
        assert_eq!(terms(good).as_deref(), Ok(good));
    }
    for bad in [
        "",
        " ",
        "\u{3164}",
        "\u{200B}",
        "\u{2800}",
        "\u{FFA0}\u{FFA0}",
        "acct\u{202e}199",
        "ac\u{0441}t_991",
        "\u{0430}cme",
        "acct  991",
        "acct\u{00A0}991",
        &"p".repeat(129),
    ] {
        assert_eq!(terms(bad), Err(PaymentTermsError::Payee), "{bad:?}");
    }
}

// --------------------------------------------- the scale of an amount (F-05)

#[test]
fn an_amount_is_counted_in_the_places_its_currency_is_listed_with() {
    let world = TestWorld::new();
    let read = |currency: &str, listed: &[(&str, u32)]| {
        let arguments = json!({
            "amount_minor": 250000, "currency": currency, "destination": "acct_991"
        })
        .to_string();
        let held = register(&world, 1, &arguments, PaymentPolicy::NotRequired).unwrap();
        let members = PaymentMembers {
            amount: AmountMember::MinorUnits {
                member: "amount_minor".to_owned(),
                exponents: CurrencyExponents::new(listed).unwrap(),
            },
            ..members()
        };
        PaymentTerms::from_ticket(&held, &members, instrument())
            .map(|terms| terms.amount().to_text())
    };
    let listed = [("USD", 2), ("JPY", 0), ("KWD", 3), ("CLF", 4)];
    // The same 250000 is 2500.00 of one currency, 250000 of another, and so on:
    // a single scale would let the agent choose the currency in which the
    // dialog states an amount a hundredfold or a thousandfold too small.
    assert_eq!(read("USD", &listed).as_deref(), Ok("2500"));
    assert_eq!(read("JPY", &listed).as_deref(), Ok("250000"));
    assert_eq!(read("KWD", &listed).as_deref(), Ok("250"));
    assert_eq!(read("CLF", &listed).as_deref(), Ok("25"));
    // The deployment states how its backend counts; a currency it does not list is refused.
    assert_eq!(read("JPY", &[("JPY", 2)]).as_deref(), Ok("2500"));
    assert_eq!(read("CHF", &listed), Err(PaymentTermsError::Currency));
    assert_eq!(read("usd", &listed), Err(PaymentTermsError::Currency));
}

#[test]
fn a_list_of_currencies_is_a_list_of_currencies() {
    let list = CurrencyExponents::new(&[("USD", 2), ("JPY", 0), ("CLF", 4)]).unwrap();
    assert_eq!(list.exponent("USD"), Some(2));
    assert_eq!(list.exponent("JPY"), Some(0));
    assert_eq!(list.exponent("CLF"), Some(4));
    assert_eq!(list.exponent("EUR"), None);
    assert_eq!(list.exponent("usd"), None);
    assert_eq!(list.exponent(""), None);
    // Not a list, not a code, listed twice, or more places than an amount has.
    assert_eq!(
        CurrencyExponents::new(&[]),
        Err(PaymentTermsError::Currency)
    );
    for code in [
        "",
        "US",
        "USDX",
        "usd",
        "Usd",
        "U5D",
        "US ",
        "\u{0055}\u{0053}\u{0044}\u{200B}",
        "€€€",
    ] {
        assert_eq!(
            CurrencyExponents::new(&[(code, 2)]),
            Err(PaymentTermsError::Currency),
            "{code:?}"
        );
    }
    assert_eq!(
        CurrencyExponents::new(&[("USD", 2), ("USD", 3)]),
        Err(PaymentTermsError::Currency)
    );
    assert_eq!(
        CurrencyExponents::new(&[("USD", 5)]),
        Err(PaymentTermsError::Amount)
    );
    assert_eq!(
        CurrencyExponents::new(&[("USD", u32::MAX)]),
        Err(PaymentTermsError::Amount)
    );
    assert!(CurrencyExponents::new(&[("USD", 4)]).is_ok());
    // The most one list holds.
    let codes: Vec<String> = (0..=CurrencyExponents::MAX_ENTRIES)
        .map(|n| {
            let letter = |shift: usize| char::from(b'A' + u8::try_from((n / shift) % 26).unwrap());
            format!("{}{}{}", letter(676), letter(26), letter(1))
        })
        .collect();
    let entries = |count: usize| -> Vec<(&str, u32)> {
        codes.iter().take(count).map(|c| (c.as_str(), 2)).collect()
    };
    assert!(CurrencyExponents::new(&entries(CurrencyExponents::MAX_ENTRIES)).is_ok());
    assert_eq!(
        CurrencyExponents::new(&entries(CurrencyExponents::MAX_ENTRIES + 1)),
        Err(PaymentTermsError::Currency)
    );
}
