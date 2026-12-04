//! Behaviour tests for H, entry codes, tickets and throughput.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_approval::webauthn::{
    ApproverKey, AssertionResponse, Ceremony, RegisteredCredential, RelyingParty,
    encoded_challenge, verify_assertion,
};
use tatarus_approval::{
    ActionClass, Admission, ApprovalError, ApprovalRequest, ApprovalSubject, ApproverSpec,
    ApproverStanding, EntryCodeKey, HoldingRule, Lane, PrincipalKind, Refusal, Resolution,
    ThroughputGovernor, ThroughputLimits, Ticket, TicketSpec, TicketState, VerifiedAssertion,
    VoidReason,
};
use tatarus_approval::{MintRequest, shape_digest};
use tatarus_canon::{Limits, parse};
use tatarus_crypto::{Ed25519Signer, MasterKey, Sha256Digest, sha256};

fn subject() -> ApprovalSubject {
    ApprovalSubject {
        tool_name: "payments.transfer".to_owned(),
        tool_pin: sha256(b"descriptor"),
        arguments: parse(
            br#"{"amount_usd":"500.50","to":"IBAN-DE89","memo":"rent"}"#,
            &Limits::default(),
        )
        .unwrap(),
        idempotency_key: Some("idem-1".to_owned()),
        target: "https://payments.internal.example/mcp".to_owned(),
        sub: "usr_alice".to_owned(),
        actor_chain: vec![
            "spiffe://prod/ns/a/sa/planner".to_owned(),
            "spiffe://prod/ns/a/sa/payer".to_owned(),
        ],
        txn: "del-0001".to_owned(),
        policy_bundle_version: "42".to_owned(),
        holding_rules: vec![
            "fin::over-limit".to_owned(),
            "floor::destructive".to_owned(),
        ],
        ticket_nonce: [7; 32],
        ticket_expires_at_ms: 1_700_000_900_000,
        preview_digest: Some(sha256(b"preview")),
    }
}

#[test]
fn h_ignores_argument_member_order_and_holding_rule_order() {
    let a = subject();
    let mut b = subject();
    b.arguments = parse(
        br#"{"memo":"rent","to":"IBAN-DE89","amount_usd":"500.50"}"#,
        &Limits::default(),
    )
    .unwrap();
    b.holding_rules.reverse();
    b.holding_rules.push("fin::over-limit".to_owned());
    assert_eq!(a.digest().unwrap(), b.digest().unwrap());
    assert!(a.digest().unwrap().prefixed().starts_with("sha256:"));
}

#[test]
fn h_changes_when_any_field_changes() {
    let base = subject().digest().unwrap();
    type Mutation = Box<dyn Fn(&mut ApprovalSubject)>;
    let mutations: Vec<(&str, Mutation)> = vec![
        ("tool_name", Box::new(|s| s.tool_name.push('x'))),
        ("tool_pin", Box::new(|s| s.tool_pin = sha256(b"other"))),
        (
            "arguments",
            Box::new(|s| {
                s.arguments = parse(
                    br#"{"amount_usd":"500.51","to":"IBAN-DE89","memo":"rent"}"#,
                    &Limits::default(),
                )
                .unwrap()
            }),
        ),
        (
            "idempotency_key",
            Box::new(|s| s.idempotency_key = Some("idem-2".to_owned())),
        ),
        (
            "idempotency_key absent",
            Box::new(|s| s.idempotency_key = None),
        ),
        ("target", Box::new(|s| s.target.push('/'))),
        ("sub", Box::new(|s| s.sub = "usr_bob".to_owned())),
        ("actor_chain order", Box::new(|s| s.actor_chain.reverse())),
        (
            "actor_chain member",
            Box::new(|s| s.actor_chain.push("spiffe://x".to_owned())),
        ),
        ("txn", Box::new(|s| s.txn = "del-0002".to_owned())),
        (
            "policy_bundle_version",
            Box::new(|s| s.policy_bundle_version = "43".to_owned()),
        ),
        (
            "holding_rules",
            Box::new(|s| s.holding_rules.push("team::new".to_owned())),
        ),
        ("ticket_nonce", Box::new(|s| s.ticket_nonce[0] = 8)),
        (
            "ticket_expires_at_ms",
            Box::new(|s| s.ticket_expires_at_ms += 1),
        ),
        (
            "preview_digest",
            Box::new(|s| s.preview_digest = Some(sha256(b"preview2"))),
        ),
        (
            "preview_digest absent",
            Box::new(|s| s.preview_digest = None),
        ),
    ];
    for (name, mutate) in mutations {
        let mut s = subject();
        mutate(&mut s);
        assert_ne!(s.digest().unwrap(), base, "{name} must change H");
    }
}

#[test]
fn request_key_ignores_ticket_specific_fields_only() {
    let a = subject();
    let mut b = subject();
    b.ticket_nonce = [9; 32];
    b.ticket_expires_at_ms += 60_000;
    b.txn = "del-0009".to_owned();
    b.preview_digest = None;
    b.policy_bundle_version = "43".to_owned();
    assert_eq!(a.request_key().unwrap(), b.request_key().unwrap());
    assert_ne!(a.digest().unwrap(), b.digest().unwrap());
    let mut c = subject();
    c.arguments = parse(br#"{"amount_usd":"1"}"#, &Limits::default()).unwrap();
    assert_ne!(a.request_key().unwrap(), c.request_key().unwrap());
}

#[test]
fn subject_validation() {
    let mut s = subject();
    s.holding_rules.clear();
    assert!(matches!(s.digest(), Err(ApprovalError::Invalid(_))));
    let mut s = subject();
    s.actor_chain.clear();
    assert!(matches!(s.digest(), Err(ApprovalError::Invalid(_))));
    let mut s = subject();
    s.ticket_expires_at_ms = u64::MAX;
    assert!(matches!(s.digest(), Err(ApprovalError::Invalid(_))));
}

fn code_key() -> EntryCodeKey {
    let master = MasterKey::from_ikm(&[3; 32]).unwrap();
    EntryCodeKey::derive(&master, "tenant-a", 20_425).unwrap()
}

#[test]
fn entry_codes_are_keyed_bound_and_forgiving_of_typing() {
    let key = code_key();
    let h = subject().digest().unwrap();
    let code = key.code(&h);
    assert_eq!(code.as_str().len(), 8);
    assert!(
        code.as_str()
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    );
    assert!(key.verify(&h, code.as_str()));
    assert!(key.verify(&h, &code.as_str().to_lowercase()));
    let (left, right) = code.as_str().split_at(4);
    assert!(key.verify(&h, &format!("{left}-{right}")));
    assert!(key.verify(&h, &code.as_str().replace('0', "O").replace('1', "l")));
    assert!(
        !format!("{code:?}").contains(code.as_str()),
        "Debug redacts the code"
    );

    // Tampering: one character changed, other H, other tenant, other day.
    let mut chars: Vec<char> = code.as_str().chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    assert!(!key.verify(&h, &chars.iter().collect::<String>()));
    assert!(!key.verify(&sha256(b"other request"), code.as_str()));
    let master = MasterKey::from_ikm(&[3; 32]).unwrap();
    assert!(
        !EntryCodeKey::derive(&master, "tenant-b", 20_425)
            .unwrap()
            .verify(&h, code.as_str())
    );
    assert!(
        !EntryCodeKey::derive(&master, "tenant-a", 20_426)
            .unwrap()
            .verify(&h, code.as_str())
    );
    assert!(!key.verify(&h, "SHORT"));
    assert!(!key.verify(&h, "UUUUUUUU"));
}

// --------------------------------------------------------------------------
// Tickets
// --------------------------------------------------------------------------

const T0: u64 = 1_700_000_000_000;
const MIN: u64 = 60_000;

/// The subject a ticket stores: its rules are the ticket's, and its expiry
/// is far enough out that the floor's clock governs.
fn ticket_subject(rules: &[HoldingRule]) -> ApprovalSubject {
    ApprovalSubject {
        holding_rules: rules.iter().map(|r| r.id.clone()).collect(),
        ticket_expires_at_ms: T0 + 48 * 60 * MIN,
        ..subject()
    }
}

fn group_rule(id: &str, group: &str, required: u8) -> HoldingRule {
    HoldingRule {
        id: id.to_owned(),
        approvers: ApproverSpec::Group {
            group: group.to_owned(),
            required,
        },
    }
}

fn spec(rules: Vec<HoldingRule>) -> TicketSpec {
    TicketSpec {
        ticket_id: "tkt-1".to_owned(),
        subject: ticket_subject(&rules),
        tenant: "tenant-a".to_owned(),
        chain_owners: vec!["usr_owner".to_owned()],
        action_classes: vec![ActionClass::ProductionDatabase],
        destructive: false,
        holding_rules: rules,
        created_at_ms: T0,
        async_ttl_ms: None,
    }
}

/// What the approver's browser and authenticator return, checked as the
/// Token Service checks it, with a throwaway Ed25519 key in place of the
/// approver's enrolled one. Deliberately not a library function: one that
/// hands out an assertion for any approver would be the bypass that sealing
/// `VerifiedAssertion` removed.
fn signed(
    challenge: [u8; 32],
    h: &Sha256Digest,
    approver: &str,
    kind: PrincipalKind,
    rule: &str,
    code: Option<&str>,
) -> VerifiedAssertion {
    const RP_ID: &str = "approve.tatarus.test";
    const ORIGIN: &str = "https://approve.tatarus.test";
    let signer = Ed25519Signer::generate().unwrap();
    let credential = RegisteredCredential {
        approver: approver.to_owned(),
        kind,
        credential_id: b"credential".to_vec(),
        key: ApproverKey::Ed25519(signer.public_key()),
        sign_count: 0,
    };
    let client = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#,
        encoded_challenge(&challenge, h)
    );
    // The RP ID hash, the UP and UV flags, and a counter of 1.
    let auth = [&sha256(RP_ID.as_bytes()).0[..], &[0x05, 0, 0, 0, 1]].concat();
    let signature = signer.sign(&[&auth[..], &sha256(client.as_bytes()).0].concat());
    let response = AssertionResponse {
        credential_id: b"credential",
        client_data_json: client.as_bytes(),
        authenticator_data: &auth,
        signature: &signature,
    };
    let ceremony = Ceremony {
        challenge_id: challenge,
        h,
        rule_id: rule,
        entry_code: code,
    };
    let rp = RelyingParty::new(RP_ID, ORIGIN).unwrap();
    verify_assertion(&rp, &credential, &ceremony, &response)
        .unwrap()
        .assertion
}

fn assertion(t: &Ticket, challenge: [u8; 32], approver: &str, rule: &str) -> VerifiedAssertion {
    signed(
        challenge,
        &t.h(),
        approver,
        PrincipalKind::Human,
        rule,
        None,
    )
}

fn member(groups: &[&str]) -> ApproverStanding {
    ApproverStanding {
        active: true,
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
    }
}

fn approve(
    t: &mut Ticket,
    approver: &str,
    rule: &str,
    groups: &[&str],
    now: u64,
) -> Result<bool, ApprovalError> {
    let c = t.issue_challenge(now)?;
    t.record_approval(
        &assertion(t, c, approver, rule),
        &member(groups),
        &code_key(),
        now,
    )
    .map(|p| p.approved)
}

#[test]
fn single_rule_approval_then_single_use_redemption() {
    let mut t = Ticket::new(spec(vec![group_rule("dba::write", "dba", 1)])).unwrap();
    assert_eq!(t.expires_at_ms(), T0 + 15 * MIN);
    assert!(!t.requires_entry_mode());
    assert!(approve(&mut t, "usr_dba1", "dba::write", &["dba"], T0 + MIN).unwrap());
    assert_eq!(t.state(T0 + MIN), TicketState::Approved);
    let preview = sha256(b"preview");
    let r = t
        .redeem(&t.h(), Some(&preview), |_| true, T0 + 2 * MIN)
        .unwrap();
    assert_eq!(
        r.approvals,
        vec![("dba::write".to_owned(), "usr_dba1".to_owned())]
    );
    assert_eq!(
        t.redeem(&t.h(), Some(&preview), |_| true, T0 + 2 * MIN),
        Err(ApprovalError::AlreadyUsed)
    );
}

#[test]
fn challenge_is_single_use_and_valid_for_five_minutes() {
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 2)])).unwrap();
    let c = t.issue_challenge(T0).unwrap();
    // Entry mode applies (second approver), so supply the code.
    let code = code_key().code(&t.h()).to_string();
    let a = signed(
        c,
        &t.h(),
        "usr_dba1",
        PrincipalKind::Human,
        "r",
        Some(&code),
    );
    // 5 min + 1 s after page load: refused.
    assert_eq!(
        t.record_approval(&a, &member(&["dba"]), &code_key(), T0 + 5 * MIN + 1_000),
        Err(ApprovalError::ChallengeInvalid)
    );
    // A fresh challenge at exactly 5 min is accepted, and cannot be reused.
    let c2 = t.issue_challenge(T0 + MIN).unwrap();
    let a2 = signed(
        c2,
        &t.h(),
        "usr_dba1",
        PrincipalKind::Human,
        "r",
        Some(&code),
    );
    assert!(
        t.record_approval(&a2, &member(&["dba"]), &code_key(), T0 + 6 * MIN)
            .is_ok()
    );
    let a3 = signed(
        c2,
        &t.h(),
        "usr_dba2",
        PrincipalKind::Human,
        "r",
        Some(&code),
    );
    assert_eq!(
        t.record_approval(&a3, &member(&["dba"]), &code_key(), T0 + 6 * MIN),
        Err(ApprovalError::ChallengeInvalid)
    );
    let unknown = assertion(&t, [0; 32], "usr_dba2", "r");
    assert_eq!(
        t.record_approval(&unknown, &member(&["dba"]), &code_key(), T0 + 6 * MIN),
        Err(ApprovalError::ChallengeInvalid)
    );
}

#[test]
fn approval_for_rule_a_does_not_satisfy_rule_b() {
    let mut t = Ticket::new(spec(vec![
        group_rule("a", "fin", 1),
        group_rule("b", "risk", 1),
    ]))
    .unwrap();
    assert_eq!(
        t.expires_at_ms(),
        T0 + 30 * MIN,
        "two approvers in total: 30 minutes"
    );
    assert!(t.requires_entry_mode());
    let key = code_key();
    let code = key.code(&t.h()).to_string();
    let c = t.issue_challenge(T0).unwrap();
    let a = signed(c, &t.h(), "usr_fin", PrincipalKind::Human, "a", Some(&code));
    let p = t.record_approval(&a, &member(&["fin"]), &key, T0).unwrap();
    assert_eq!(
        (p.approved, p.remaining_rules),
        (false, vec!["b".to_owned()])
    );
    assert_eq!(t.state(T0), TicketState::Pending);
    assert_eq!(
        t.redeem(&t.h(), Some(&sha256(b"preview")), |_| true, T0),
        Err(ApprovalError::NotApproved)
    );
    // The fin approver cannot approve rule b (not in risk group).
    let c = t.issue_challenge(T0).unwrap();
    let a = signed(c, &t.h(), "usr_fin", PrincipalKind::Human, "b", Some(&code));
    assert!(matches!(
        t.record_approval(&a, &member(&["fin"]), &key, T0),
        Err(ApprovalError::NotEligible(_))
    ));
    let c = t.issue_challenge(T0).unwrap();
    let a = signed(
        c,
        &t.h(),
        "usr_risk",
        PrincipalKind::Human,
        "b",
        Some(&code),
    );
    assert!(
        t.record_approval(&a, &member(&["risk"]), &key, T0)
            .unwrap()
            .approved
    );
}

#[test]
fn eligibility_rules() {
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    // The sub user cannot approve as a group approver, even in the group.
    assert!(matches!(
        approve(&mut t, "usr_alice", "r", &["dba"], T0),
        Err(ApprovalError::NotEligible(_))
    ));
    // Neither can the owner of an agent in the chain.
    assert!(matches!(
        approve(&mut t, "usr_owner", "r", &["dba"], T0),
        Err(ApprovalError::NotEligible(_))
    ));
    // Not in the group.
    assert!(matches!(
        approve(&mut t, "usr_x", "r", &["other"], T0),
        Err(ApprovalError::NotEligible(_))
    ));
    // A workload never approves.
    let c = t.issue_challenge(T0).unwrap();
    let a = signed(
        c,
        &t.h(),
        "spiffe://prod/ns/a/sa/bot",
        PrincipalKind::Workload,
        "r",
        None,
    );
    assert!(matches!(
        t.record_approval(&a, &member(&["dba"]), &code_key(), T0),
        Err(ApprovalError::NotEligible(_))
    ));
    // Revoked or deactivated approver.
    let c = t.issue_challenge(T0).unwrap();
    let inactive = ApproverStanding {
        active: false,
        groups: vec!["dba".to_owned()],
    };
    assert!(matches!(
        t.record_approval(
            &assertion(&t, c, "usr_dba", "r"),
            &inactive,
            &code_key(),
            T0
        ),
        Err(ApprovalError::NotEligible(_))
    ));
    // Assertion over a different H.
    let c = t.issue_challenge(T0).unwrap();
    let a = signed(
        c,
        &sha256(b"something else"),
        "usr_dba",
        PrincipalKind::Human,
        "r",
        None,
    );
    assert_eq!(
        t.record_approval(&a, &member(&["dba"]), &code_key(), T0),
        Err(ApprovalError::DigestMismatch)
    );
    // Unknown rule.
    assert!(matches!(
        approve(&mut t, "usr_dba", "nope", &["dba"], T0),
        Err(ApprovalError::NotEligible(_))
    ));
    assert_eq!(t.state(T0), TicketState::Pending);
}

#[test]
fn sub_user_rule_only_accepts_the_sub_user() {
    let rule = HoldingRule {
        id: "own-data".to_owned(),
        approvers: ApproverSpec::SubUser,
    };
    let mut t = Ticket::new(spec(vec![rule])).unwrap();
    assert!(matches!(
        approve(&mut t, "usr_bob", "own-data", &[], T0),
        Err(ApprovalError::NotEligible(_))
    ));
    assert!(approve(&mut t, "usr_alice", "own-data", &[], T0).unwrap());
}

#[test]
fn two_person_rule_needs_two_distinct_people_and_entry_mode() {
    let mut t = Ticket::new(spec(vec![group_rule("r", "fin", 2)])).unwrap();
    let key = code_key();
    let code = key.code(&t.h()).to_string();
    let rec = |t: &mut Ticket, who: &str, code: Option<&str>| {
        let c = t.issue_challenge(T0).unwrap();
        let a = signed(c, &t.h(), who, PrincipalKind::Human, "r", code);
        t.record_approval(&a, &member(&["fin"]), &key, T0)
    };
    assert_eq!(rec(&mut t, "usr_f1", None), Err(ApprovalError::EntryCode));
    assert_eq!(
        rec(&mut t, "usr_f1", Some("00000000")),
        Err(ApprovalError::EntryCode)
    );
    assert!(!rec(&mut t, "usr_f1", Some(&code)).unwrap().approved);
    assert!(matches!(
        rec(&mut t, "usr_f1", Some(&code)),
        Err(ApprovalError::NotEligible(_))
    ));
    assert!(rec(&mut t, "usr_f2", Some(&code)).unwrap().approved);
}

#[test]
fn entry_mode_for_financial_and_destructive() {
    let mut s = spec(vec![group_rule("r", "fin", 1)]);
    s.action_classes = vec![ActionClass::FinancialTransaction];
    assert!(Ticket::new(s).unwrap().requires_entry_mode());
    let mut s = spec(vec![group_rule("r", "fin", 1)]);
    s.destructive = true;
    assert!(Ticket::new(s).unwrap().requires_entry_mode());
}

#[test]
fn clocks_and_expiry() {
    let t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    assert_eq!(t.state(T0 + 15 * MIN - 1), TicketState::Pending);
    assert_eq!(t.state(T0 + 15 * MIN), TicketState::Expired);
    let mut s = spec(vec![group_rule("r", "dba", 1)]);
    s.async_ttl_ms = Some(48 * 60 * MIN);
    assert_eq!(
        Ticket::new(s).unwrap().expires_at_ms(),
        T0 + 24 * 60 * MIN,
        "async capped at 24 h"
    );
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    assert_eq!(
        t.issue_challenge(T0 + 15 * MIN),
        Err(ApprovalError::Expired)
    );
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    assert_eq!(
        t.redeem(&t.h(), Some(&sha256(b"preview")), |_| true, T0 + 15 * MIN),
        Err(ApprovalError::Expired)
    );
}

#[test]
fn redemption_voids_on_changed_digest_or_preview() {
    let preview = sha256(b"preview");
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    assert_eq!(
        t.redeem(&sha256(b"different request"), Some(&preview), |_| true, T0),
        Err(ApprovalError::Voided)
    );
    assert_eq!(t.state(T0), TicketState::Voided(VoidReason::DigestMismatch));
    assert_eq!(
        t.redeem(&t.h(), Some(&preview), |_| true, T0),
        Err(ApprovalError::Voided)
    );

    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    assert_eq!(
        t.redeem(&t.h(), Some(&sha256(b"rows changed")), |_| true, T0),
        Err(ApprovalError::Voided)
    );
    assert_eq!(t.state(T0), TicketState::Voided(VoidReason::PreviewChanged));

    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    assert_eq!(
        t.redeem(&t.h(), None, |_| true, T0),
        Err(ApprovalError::Voided),
        "missing preview is not the approved preview"
    );
}

#[test]
fn revoked_approver_withdraws_the_approval_at_redemption() {
    let preview = sha256(b"preview");
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    assert_eq!(
        t.redeem(&t.h(), Some(&preview), |who| who != "usr_dba", T0),
        Err(ApprovalError::ApprovalWithdrawn)
    );
    assert_eq!(t.state(T0), TicketState::Pending);
    approve(&mut t, "usr_dba2", "r", &["dba"], T0).unwrap();
    assert!(t.redeem(&t.h(), Some(&preview), |_| true, T0).is_ok());
}

#[test]
fn deny_and_void_are_final() {
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    t.deny(T0);
    assert_eq!(t.state(T0), TicketState::Denied);
    assert_eq!(
        approve(&mut t, "usr_dba", "r", &["dba"], T0),
        Err(ApprovalError::NotPending)
    );
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    t.void(VoidReason::Revoked, T0);
    assert_eq!(
        t.redeem(&t.h(), Some(&sha256(b"preview")), |_| true, T0),
        Err(ApprovalError::Voided)
    );
}

#[test]
fn ticket_spec_validation() {
    assert!(Ticket::new(spec(vec![])).is_err());
    assert!(Ticket::new(spec(vec![group_rule("r", "g", 1), group_rule("r", "g", 1)])).is_err());
    assert!(Ticket::new(spec(vec![group_rule("r", "g", 0)])).is_err());
    assert!(Ticket::new(spec(vec![group_rule("r", "g", 3)])).is_err());
}

// --------------------------------------------------------------------------
// Throughput
// --------------------------------------------------------------------------

fn req(n: u32, txn: &str, agent: &str, user: &str, team: &str) -> ApprovalRequest {
    ApprovalRequest {
        request_key: sha256(&n.to_be_bytes()),
        txn: txn.to_owned(),
        agent: agent.to_owned(),
        user: user.to_owned(),
        team: team.to_owned(),
        group: None,
        lane: Lane::InteractivePersonal,
    }
}

fn admitted(a: &Admission) -> bool {
    matches!(a, Admission::Admitted { .. })
}

#[test]
fn three_pending_per_tree() {
    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    for i in 0..3 {
        assert!(admitted(&g.admit(
            &req(i, "del-1", "agent", "u", "t"),
            &format!("t{i}"),
            T0
        )));
    }
    assert_eq!(
        g.admit(&req(3, "del-1", "agent", "u", "t"), "t3", T0),
        Admission::Refused(Refusal::TreePendingLimit)
    );
    assert_eq!(Refusal::TreePendingLimit.http_status(), 429);
    g.resolve("t0", Resolution::Approved, T0);
    assert!(admitted(&g.admit(
        &req(3, "del-1", "agent", "u", "t"),
        "t3",
        T0
    )));
}

#[test]
fn hourly_limits_per_agent_user_and_team() {
    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    // 12 per agent: each request in its own tree and user.
    for i in 0..12 {
        let r = req(i, &format!("del-{i}"), "agent-a", &format!("u{i}"), "team");
        assert!(admitted(&g.admit(&r, &format!("a{i}"), T0 + u64::from(i))));
        g.resolve(&format!("a{i}"), Resolution::Approved, T0);
    }
    let r = req(100, "del-x", "agent-a", "ux", "team");
    assert_eq!(
        g.admit(&r, "a12", T0 + 100),
        Admission::Refused(Refusal::AgentRate)
    );
    // An hour after the first, its slot is free again.
    assert!(admitted(&g.admit(&r, "a12", T0 + 60 * MIN)));

    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    for i in 0..12 {
        let r = req(i, &format!("del-{i}"), &format!("agent{i}"), "usr", "team");
        assert!(admitted(&g.admit(&r, &format!("u{i}"), T0)));
        g.resolve(&format!("u{i}"), Resolution::Approved, T0);
    }
    assert_eq!(
        g.admit(&req(99, "d", "agent-z", "usr", "team"), "x", T0),
        Admission::Refused(Refusal::UserRate)
    );

    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    for i in 0..60 {
        let r = req(
            i,
            &format!("del-{i}"),
            &format!("agent{i}"),
            &format!("u{i}"),
            "team",
        );
        assert!(admitted(&g.admit(&r, &format!("m{i}"), T0)), "{i}");
        g.resolve(&format!("m{i}"), Resolution::Approved, T0);
    }
    assert_eq!(
        g.admit(&req(999, "d", "agent-z", "uz", "team"), "x", T0),
        Admission::Refused(Refusal::TeamRate)
    );
}

#[test]
fn group_queue_of_ten_with_lanes() {
    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    let grp = |n: u32, lane: Lane| ApprovalRequest {
        group: Some("dba".to_owned()),
        lane,
        ..req(
            n,
            &format!("del-{n}"),
            &format!("agent{n}"),
            &format!("u{n}"),
            "team",
        )
    };
    for i in 0..9 {
        assert!(admitted(&g.admit(
            &grp(i, Lane::InteractiveGroup),
            &format!("g{i}"),
            T0
        )));
    }
    assert!(admitted(&g.admit(&grp(9, Lane::Batch), "g9", T0)));
    // Full. Another batch request is refused with 503 + Retry-After.
    let refused = g.admit(&grp(10, Lane::Batch), "g10", T0);
    assert_eq!(
        refused,
        Admission::Refused(Refusal::GroupQueueFull {
            retry_after_ms: 60_000
        })
    );
    assert_eq!(
        Refusal::GroupQueueFull { retry_after_ms: 1 }.http_status(),
        503
    );
    // An interactive group request outranks the batch ticket and sheds it.
    assert_eq!(
        g.admit(&grp(11, Lane::InteractiveGroup), "g11", T0),
        Admission::Admitted {
            shed: Some("g9".to_owned())
        }
    );
    // Now all ten are interactive-group: another one is refused.
    assert!(matches!(
        g.admit(&grp(12, Lane::InteractiveGroup), "g12", T0),
        Admission::Refused(Refusal::GroupQueueFull { .. })
    ));
    assert_eq!(g.pending_count(), 10);
}

#[test]
fn duplicates_join_pending_and_recent_denials_are_remembered() {
    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    let r = req(1, "del-1", "agent", "u", "t");
    assert!(admitted(&g.admit(&r, "t1", T0)));
    let again = ApprovalRequest {
        txn: "del-2".to_owned(),
        ..r.clone()
    };
    assert_eq!(
        g.admit(&again, "t2", T0),
        Admission::JoinPending {
            ticket_id: "t1".to_owned()
        }
    );
    g.resolve("t1", Resolution::Denied, T0);
    assert_eq!(
        g.admit(&r, "t3", T0 + 15 * MIN - 1),
        Admission::DeniedAsDuplicate
    );
    assert!(admitted(&g.admit(&r, "t3", T0 + 15 * MIN)));
}

#[test]
fn repeated_denials_suspend_the_tree() {
    let mut g = ThroughputGovernor::new(ThroughputLimits::default());
    for i in 0..3 {
        assert!(admitted(&g.admit(
            &req(i, "del-1", "agent", "u", "t"),
            &format!("t{i}"),
            T0
        )));
        g.resolve(&format!("t{i}"), Resolution::Denied, T0);
    }
    assert!(g.is_suspended("del-1"));
    assert_eq!(
        g.admit(&req(9, "del-1", "agent", "u", "t"), "t9", T0),
        Admission::Refused(Refusal::TreeSuspended)
    );
    assert!(admitted(&g.admit(
        &req(9, "del-2", "agent", "u", "t"),
        "t9",
        T0
    )));
}

// ------------------------------------------------- redemption at the mint

/// The values a Token Service reads from the dispatch intent and the
/// verified parent token, owned so a test can change one of them.
#[derive(Clone)]
struct Minting {
    presented_h: Sha256Digest,
    tool_name: String,
    tool_pin: Sha256Digest,
    shape: Sha256Digest,
    idempotency_key: Option<String>,
    target: String,
    sub: String,
    actor_chain: Vec<String>,
    txn: String,
    bundle: String,
}

impl Minting {
    fn of(t: &Ticket) -> Self {
        let s = &t.spec().subject;
        Self {
            presented_h: t.h(),
            tool_name: s.tool_name.clone(),
            tool_pin: s.tool_pin,
            shape: shape_digest(&s.arguments).unwrap(),
            idempotency_key: s.idempotency_key.clone(),
            target: s.target.clone(),
            sub: s.sub.clone(),
            actor_chain: s.actor_chain.clone(),
            txn: s.txn.clone(),
            bundle: s.policy_bundle_version.clone(),
        }
    }

    fn request(&self) -> MintRequest<'_> {
        MintRequest {
            presented_h: &self.presented_h,
            tool_name: &self.tool_name,
            tool_pin: &self.tool_pin,
            shape_digest: &self.shape,
            idempotency_key: self.idempotency_key.as_deref(),
            target: &self.target,
            sub: &self.sub,
            actor_chain: &self.actor_chain,
            txn: &self.txn,
            policy_bundle_version: &self.bundle,
        }
    }
}

/// One altered field of a mint request.
type Change = Box<dyn Fn(&mut Minting)>;

fn approved_ticket() -> Ticket {
    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    approve(&mut t, "usr_dba", "r", &["dba"], T0).unwrap();
    t
}

#[test]
fn the_mint_recomputes_h_and_redeems_once() {
    let preview = sha256(b"preview");
    let mut t = approved_ticket();
    let m = Minting::of(&t);
    let r = t
        .redeem_at_mint(&m.request(), Some(&preview), |_| true, T0 + MIN)
        .unwrap();
    assert_eq!(r.h, t.h());
    assert_eq!(t.state(T0 + MIN), TicketState::Redeemed);
    // A second node presenting the same ticket finds it spent.
    assert_eq!(
        t.redeem_at_mint(&m.request(), Some(&preview), |_| true, T0 + MIN),
        Err(ApprovalError::AlreadyUsed)
    );
}

#[test]
fn the_mint_voids_an_approval_for_any_other_request() {
    let preview = sha256(b"preview");
    let other_args = parse(
        br#"{"amount_usd":"500.50","to":"IBAN-GB82","memo":"rent"}"#,
        &Limits::default(),
    )
    .unwrap();
    let cases: Vec<(&str, Change)> = vec![
        ("presented H", Box::new(|m| m.presented_h = sha256(b"x"))),
        ("tool", Box::new(|m| m.tool_name = "payments.refund".into())),
        (
            "tool pin",
            Box::new(|m| m.tool_pin = sha256(b"descriptor v2")),
        ),
        (
            "arguments",
            Box::new(move |m| m.shape = shape_digest(&other_args).unwrap()),
        ),
        ("idempotency key", Box::new(|m| m.idempotency_key = None)),
        (
            "target",
            Box::new(|m| m.target = "https://evil.example/mcp".into()),
        ),
        ("sub", Box::new(|m| m.sub = "usr_bob".into())),
        ("actor chain order", Box::new(|m| m.actor_chain.reverse())),
        ("txn", Box::new(|m| m.txn = "del-0002".into())),
        ("bundle", Box::new(|m| m.bundle = "43".into())),
    ];
    for (name, change) in cases {
        let mut t = approved_ticket();
        let mut m = Minting::of(&t);
        change(&mut m);
        assert_eq!(
            t.redeem_at_mint(&m.request(), Some(&preview), |_| true, T0),
            Err(ApprovalError::Voided),
            "{name}"
        );
        assert_eq!(
            t.state(T0),
            TicketState::Voided(VoidReason::DigestMismatch),
            "{name}"
        );
        // Void is final: the right request cannot use it afterwards.
        assert_eq!(
            t.redeem_at_mint(&Minting::of(&t).request(), Some(&preview), |_| true, T0),
            Err(ApprovalError::Voided),
            "{name}"
        );
    }
}

#[test]
fn the_mint_checks_the_preview_clock_and_approvers_too() {
    let mut t = approved_ticket();
    let m = Minting::of(&t);
    assert_eq!(
        t.redeem_at_mint(&m.request(), Some(&sha256(b"rows changed")), |_| true, T0),
        Err(ApprovalError::Voided)
    );
    assert_eq!(t.state(T0), TicketState::Voided(VoidReason::PreviewChanged));

    let mut t = approved_ticket();
    let m = Minting::of(&t);
    assert_eq!(
        t.redeem_at_mint(
            &m.request(),
            Some(&sha256(b"preview")),
            |_| true,
            T0 + 15 * MIN
        ),
        Err(ApprovalError::Expired)
    );

    let mut t = approved_ticket();
    let m = Minting::of(&t);
    assert_eq!(
        t.redeem_at_mint(&m.request(), Some(&sha256(b"preview")), |_| false, T0),
        Err(ApprovalError::ApprovalWithdrawn)
    );

    let mut t = Ticket::new(spec(vec![group_rule("r", "dba", 1)])).unwrap();
    let m = Minting::of(&t);
    assert_eq!(
        t.redeem_at_mint(&m.request(), Some(&sha256(b"preview")), |_| true, T0),
        Err(ApprovalError::NotApproved)
    );
}

#[test]
fn a_ticket_names_the_rules_and_expiry_its_subject_names() {
    // The ticket asks approvers for rules H does not name: refused.
    let mut s = spec(vec![group_rule("r", "dba", 1)]);
    s.subject.holding_rules = vec!["other".to_owned()];
    assert!(matches!(Ticket::new(s), Err(ApprovalError::Invalid(_))));
    // H names a rule nobody is asked to approve: refused.
    let mut s = spec(vec![group_rule("r", "dba", 1)]);
    s.subject.holding_rules.push("unasked".to_owned());
    assert!(matches!(Ticket::new(s), Err(ApprovalError::Invalid(_))));
    // An expiry that is already past at registration: refused.
    let mut s = spec(vec![group_rule("r", "dba", 1)]);
    s.subject.ticket_expires_at_ms = T0;
    assert!(matches!(Ticket::new(s), Err(ApprovalError::Invalid(_))));
    // A signed expiry earlier than the floor's clock ends the ticket then.
    let mut s = spec(vec![group_rule("r", "dba", 1)]);
    s.subject.ticket_expires_at_ms = T0 + 5 * MIN;
    let t = Ticket::new(s).unwrap();
    assert_eq!(t.expires_at_ms(), T0 + 5 * MIN);
    assert_eq!(t.state(T0 + 5 * MIN), TicketState::Expired);
}

#[test]
fn shape_digest_leaves_out_only_a_string_idempotency_key() {
    let a = parse(br#"{"x":1,"idempotencyKey":"k1"}"#, &Limits::default()).unwrap();
    let b = parse(br#"{"idempotencyKey":"k2","x":1}"#, &Limits::default()).unwrap();
    let c = parse(br#"{"x":2,"idempotencyKey":"k1"}"#, &Limits::default()).unwrap();
    assert_eq!(shape_digest(&a).unwrap(), shape_digest(&b).unwrap());
    assert_ne!(shape_digest(&a).unwrap(), shape_digest(&c).unwrap());
    // A key that is not a string travels nowhere else, so it stays bound.
    let n1 = parse(br#"{"x":1,"idempotencyKey":1}"#, &Limits::default()).unwrap();
    let n2 = parse(br#"{"x":1,"idempotencyKey":2}"#, &Limits::default()).unwrap();
    assert_ne!(shape_digest(&n1).unwrap(), shape_digest(&n2).unwrap());
}
