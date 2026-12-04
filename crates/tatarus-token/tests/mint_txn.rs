//! The Token Service's mint transaction: intent precondition, holds by open
//! operations, approval redemption (rule 11) and cumulative limits, applied
//! all or nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::cell::Cell;
use std::collections::HashMap;

use tatarus_approval::webauthn::{
    ApproverKey, AssertionResponse, Ceremony, RegisteredCredential, RelyingParty,
    encoded_challenge, verify_assertion,
};
use tatarus_approval::{
    ActionClass, ApprovalError, ApprovalSubject, ApproverSpec, ApproverStanding, EntryCodeKey,
    HoldingRule, PrincipalKind, Ticket, TicketSpec, TicketState, VerifiedAssertion, shape_digest,
};
use tatarus_canon::{Limits, parse};
use tatarus_crypto::{Ed25519Signer, MasterKey, Sha256Digest, sha256};
use tatarus_receipt::{DispatchIntent, EnforcementMode, Event, MintHold, Outcome, ReceiptFields};
use tatarus_token::{
    Ceiling, ClusterRole, DurableIntent, IntentLog, IntentLogUnavailable, LimitError, LimitRule,
    MintCall, MintLedger, MintRefusal, PresentedApproval, RunningTotals, SettleError, Spend,
};

const T0: u64 = 1_700_000_000_000;
const MIN: u64 = 60_000;
const NOW: u64 = T0 + 2 * MIN;
const TARGET: &str = "https://payments.internal.example/mcp";
const NONCE: [u8; 32] = [7; 32];

fn subject() -> ApprovalSubject {
    ApprovalSubject {
        tool_name: "payments.transfer".to_owned(),
        tool_pin: sha256(b"descriptor"),
        arguments: parse(
            br#"{"amount":"600.00","to":"IBAN-DE89","idempotencyKey":"idem-1"}"#,
            &Limits::default(),
        )
        .unwrap(),
        idempotency_key: Some("idem-1".to_owned()),
        target: TARGET.to_owned(),
        sub: "usr_alice".to_owned(),
        actor_chain: vec!["spiffe://prod/ns/a/sa/payer".to_owned()],
        txn: "del-0001".to_owned(),
        policy_bundle_version: "42".to_owned(),
        holding_rules: vec!["fin::over-limit".to_owned()],
        ticket_nonce: NONCE,
        ticket_expires_at_ms: T0 + 48 * 60 * MIN,
        preview_digest: None,
    }
}

/// A ticket for `subject()`, approved by one member of `finance`.
fn approved_ticket() -> Ticket {
    let rule = HoldingRule {
        id: "fin::over-limit".to_owned(),
        approvers: ApproverSpec::Group {
            group: "finance".to_owned(),
            required: 1,
        },
    };
    let mut t = Ticket::new(TicketSpec {
        ticket_id: "tkt-1".to_owned(),
        subject: subject(),
        tenant: "acme".to_owned(),
        chain_owners: vec!["usr_owner".to_owned()],
        action_classes: vec![ActionClass::FinancialTransaction],
        destructive: false,
        holding_rules: vec![rule],
        created_at_ms: T0,
        async_ttl_ms: None,
    })
    .unwrap();
    let key = EntryCodeKey::derive(&MasterKey::from_ikm(&[3; 32]).unwrap(), "acme", 1).unwrap();
    let challenge = t.issue_challenge(T0 + MIN).unwrap();
    // Financial tickets are approved in entry mode.
    let code = key.code(&t.h()).to_string();
    let assertion = signed(challenge, &t.h(), "usr_cfo", "fin::over-limit", Some(&code));
    let standing = ApproverStanding {
        active: true,
        groups: vec!["finance".to_owned()],
    };
    assert!(
        t.record_approval(&assertion, &standing, &key, T0 + MIN)
            .unwrap()
            .approved
    );
    t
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
    rule: &str,
    code: Option<&str>,
) -> VerifiedAssertion {
    const RP_ID: &str = "approve.tatarus.test";
    const ORIGIN: &str = "https://approve.tatarus.test";
    let signer = Ed25519Signer::generate().unwrap();
    let credential = RegisteredCredential {
        approver: approver.to_owned(),
        kind: PrincipalKind::Human,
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

/// 1,000.00 per user and per agent over a day.
fn daily() -> LimitRule {
    let c = Ceiling {
        amount: 100_000,
        window_ms: 24 * 60 * MIN,
    };
    LimitRule::new("payments::daily", "EUR", c, c).unwrap()
}

/// The Receipt WAL as the Token Service sees it. It keeps the receipt the
/// Engine wrote for each intent, so the mint sees only what a receipt
/// carries: no shape digest and no deadline.
#[derive(Default)]
struct Wal {
    receipts: HashMap<String, ReceiptFields>,
    down: Cell<bool>,
}

impl IntentLog for Wal {
    fn durable_intent(&self, op_id: &str) -> Result<Option<DurableIntent>, IntentLogUnavailable> {
        if self.down.get() {
            return Err(IntentLogUnavailable);
        }
        Ok(self
            .receipts
            .get(op_id)
            .and_then(DurableIntent::from_receipt))
    }
}

fn receipt(intent: &DispatchIntent) -> ReceiptFields {
    intent.receipt_fields(
        "2023-11-14T22:15:20.000Z".to_owned(),
        "node-a".to_owned(),
        EnforcementMode::Gateway,
    )
}

/// One edit to an intent.
type Change = Box<dyn Fn(&mut DispatchIntent)>;

struct World {
    wal: Wal,
    rule: LimitRule,
    tool_pin: Sha256Digest,
    shape: Sha256Digest,
    request: Sha256Digest,
    other_shape: Sha256Digest,
    other_request: Sha256Digest,
    h: Sha256Digest,
    chain: Vec<String>,
}

/// The tool every call in this file names.
const TOOL: &str = "payments.transfer";

/// A ledger with `approved_ticket()` registered and acme's totals open, and
/// no cumulative limit on any tool.
fn ledger_without_limits() -> MintLedger {
    let mut ledger = MintLedger::new();
    ledger.register_ticket(approved_ticket()).unwrap();
    ledger.open_totals("acme", RunningTotals::new());
    ledger
}

/// [`ledger_without_limits`] with acme's daily limit on [`TOOL`].
fn ledger() -> MintLedger {
    let mut ledger = ledger_without_limits();
    ledger.set_limit("acme", TOOL, daily());
    ledger
}

fn mint(
    l: &mut MintLedger,
    w: &World,
    call: &MintCall<'_>,
) -> Result<Option<Sha256Digest>, MintRefusal> {
    l.mint(call, &w.wal, &|_| true, NOW).map(|g| g.approval)
}

fn spent(l: &MintLedger, w: &World) -> u64 {
    l.totals("acme")
        .unwrap()
        .running_total(
            &w.rule,
            tatarus_token::Counter::User,
            "acme",
            "usr_alice",
            NOW,
        )
        .unwrap()
}

fn ticket_state(l: &mut MintLedger) -> TicketState {
    l.ticket_mut(&NONCE).unwrap().state(NOW)
}

impl World {
    fn new() -> Self {
        let h = approved_ticket().h();
        let mut w = Self {
            wal: Wal::default(),
            rule: daily(),
            tool_pin: sha256(b"descriptor"),
            shape: shape_digest(&subject().arguments).unwrap(),
            request: sha256(b"canonical request"),
            other_shape: sha256(b"another shape"),
            other_request: sha256(b"another request"),
            h,
            chain: subject().actor_chain,
        };
        for op in ["op-1", "op-2", "op-3", "op-4"] {
            w.put(&w.intent_for(op));
        }
        w
    }

    /// The intent the Engine wrote for `call(op)`, due in 30 s.
    fn intent_for(&self, op: &str) -> DispatchIntent {
        DispatchIntent {
            op_id: op.to_owned(),
            txn: "del-0001".to_owned(),
            target: TARGET.to_owned(),
            tool_name: "payments.transfer".to_owned(),
            tool_pin: self.tool_pin.prefixed(),
            request_digest: self.request.prefixed(),
            shape_digest: self.shape.prefixed(),
            idempotency_key: Some("idem-1".to_owned()),
            registry_entry_version: 1,
            bundle_version: 42,
            revocation_list_seq: 7,
            deadline_ms: NOW + 30_000,
        }
    }

    fn put(&mut self, intent: &DispatchIntent) {
        self.put_as(&intent.op_id.clone(), intent);
    }

    /// Writes `intent`'s receipt under `op`, whatever op id it names.
    fn put_as(&mut self, op: &str, intent: &DispatchIntent) {
        self.wal.receipts.insert(op.to_owned(), receipt(intent));
    }

    /// A recorded, approved 600.00 transfer.
    fn call<'a>(&'a self, op_id: &'a str) -> MintCall<'a> {
        MintCall {
            op_id,
            tenant: "acme",
            agent: "spiffe://prod/ns/a/sa/payer",
            sub: "usr_alice",
            actor_chain: &self.chain,
            txn: "del-0001",
            target: TARGET,
            tool_name: "payments.transfer",
            tool_pin: &self.tool_pin,
            shape_digest: &self.shape,
            request_digest: &self.request,
            idempotency_key: Some("idem-1"),
            registry_entry_version: 1,
            policy_bundle_version: "42",
            deadline_ms: NOW + 30_000,
            high_impact: true,
            approval_required: true,
            approval: Some(PresentedApproval {
                ticket_nonce: &NONCE,
                h: &self.h,
                preview_now: None,
            }),
            spend: Some(Spend {
                amount: 60_000,
                currency: "EUR",
                role: ClusterRole::Home,
            }),
            revoked: false,
        }
    }

    /// A recorded call that spends against the limit with no approval.
    fn spend_only<'a>(&'a self, op_id: &'a str) -> MintCall<'a> {
        MintCall {
            approval_required: false,
            approval: None,
            ..self.call(op_id)
        }
    }

    /// A recorded high-impact call with no approval and no amount. A ledger
    /// with a limit on the tool refuses it ([`MintRefusal::SpendRequired`]),
    /// so the tests of holds run on [`ledger_without_limits`].
    fn plain<'a>(&'a self, op_id: &'a str) -> MintCall<'a> {
        MintCall {
            approval_required: false,
            approval: None,
            spend: None,
            ..self.call(op_id)
        }
    }

    /// Records the intent of a different request to the same tool and
    /// target under `op_id`; [`World::as_other`] changes a call to match.
    fn other(&mut self, op_id: &str) -> DispatchIntent {
        let mut intent = self.intent_for(op_id);
        intent.request_digest = self.other_request.prefixed();
        intent.shape_digest = self.other_shape.prefixed();
        self.put(&intent);
        intent
    }

    fn as_other<'a>(&'a self, base: MintCall<'a>) -> MintCall<'a> {
        MintCall {
            shape_digest: &self.other_shape,
            request_digest: &self.other_request,
            ..base
        }
    }
}

#[test]
fn an_approved_call_mints_once_writes_h_and_reserves_its_amount() {
    let w = World::new();
    let mut l = ledger();
    let h = w.h;
    assert_eq!(mint(&mut l, &w, &w.call("op-1")), Ok(Some(h)));
    assert_eq!(spent(&l, &w), 60_000);
    assert_eq!(ticket_state(&mut l), TicketState::Redeemed);
    // The same operation never mints twice.
    assert_eq!(
        mint(&mut l, &w, &w.call("op-1")),
        Err(MintRefusal::AlreadyMinted)
    );
    // The same request under another operation, while the first is open,
    // is a possible duplicate.
    assert_eq!(
        mint(&mut l, &w, &w.call("op-2")),
        Err(MintRefusal::Held(MintHold::PossibleDuplicate {
            op_id: "op-1".to_owned()
        }))
    );
    // Once the first has closed, the approval is still spent.
    l.settle("op-1", Outcome::Committed).unwrap();
    assert_eq!(
        mint(&mut l, &w, &w.call("op-2")),
        Err(MintRefusal::Approval(ApprovalError::AlreadyUsed))
    );
    assert_eq!(spent(&l, &w), 60_000);
}

#[test]
fn a_recorded_call_needs_a_durable_intent_for_the_same_request() {
    let mut w = World::new();
    let mut l = ledger();
    // No intent at all.
    assert_eq!(
        mint(&mut l, &w, &w.call("op-9")),
        Err(MintRefusal::NoIntent)
    );
    // The WAL cannot answer: an outage, never "no intent".
    w.wal.down.set(true);
    let e = mint(&mut l, &w, &w.call("op-1")).unwrap_err();
    assert_eq!(e, MintRefusal::IntentLogUnavailable);
    assert!(e.is_dependency());
    w.wal.down.set(false);
    // An intent that differs from the request in any field the WAL holds.
    let changes: Vec<(&str, Change)> = vec![
        ("op id", Box::new(|i| i.op_id = "op-other".into())),
        ("tree", Box::new(|i| i.txn = "del-0002".into())),
        (
            "target",
            Box::new(|i| i.target = "https://other.example/mcp".into()),
        ),
        ("tool", Box::new(|i| i.tool_name = "payments.refund".into())),
        (
            "pin",
            Box::new(|i| i.tool_pin = sha256(b"other").prefixed()),
        ),
        (
            "request",
            Box::new(|i| i.request_digest = sha256(b"other").prefixed()),
        ),
        ("entry version", Box::new(|i| i.registry_entry_version = 2)),
        (
            "key",
            Box::new(|i| i.idempotency_key = Some("idem-2".into())),
        ),
        ("no key", Box::new(|i| i.idempotency_key = None)),
        ("bundle", Box::new(|i| i.bundle_version = 43)),
    ];
    for (what, change) in &changes {
        let mut intent = w.intent_for("op-5");
        change(&mut intent);
        w.put_as("op-5", &intent);
        assert_eq!(
            mint(&mut l, &w, &w.call("op-5")),
            Err(MintRefusal::IntentMismatch),
            "{what}"
        );
    }
    // Every refusal left the ticket and the totals as they were.
    assert_eq!(ticket_state(&mut l), TicketState::Approved);
    assert_eq!(spent(&l, &w), 0);
    let h = w.h;
    assert_eq!(mint(&mut l, &w, &w.call("op-1")), Ok(Some(h)));

    // An unrecorded call (not high-impact, no approval, no amount, to a tool
    // with no limit) mints without an intent; the mint log still records it.
    let low = MintCall {
        high_impact: false,
        tool_name: "payments.balance",
        ..w.plain("op-low")
    };
    assert_eq!(mint(&mut l, &w, &low), Ok(None));
    assert_eq!(mint(&mut l, &w, &low), Err(MintRefusal::AlreadyMinted));
}

#[test]
fn an_open_operation_past_its_deadline_holds_recorded_calls_to_its_target() {
    let mut w = World::new();
    let mut l = ledger_without_limits();
    // op-1 was due a minute ago.
    let due = MintCall {
        deadline_ms: NOW - MIN,
        ..w.plain("op-1")
    };
    assert_eq!(mint(&mut l, &w, &due), Ok(None));
    l.settle("op-1", Outcome::Unknown).unwrap();

    let held = Err(MintRefusal::Held(MintHold::UnresolvedUnknown {
        op_id: "op-1".to_owned(),
    }));
    // The same request, and another request to the same target, are held.
    assert_eq!(mint(&mut l, &w, &w.plain("op-2")), held);
    w.other("op-5");
    let other = w.as_other(w.plain("op-5"));
    assert_eq!(mint(&mut l, &w, &other), held);
    // An unrecorded call to that target, and a recorded call elsewhere, are
    // not held.
    let low = MintCall {
        high_impact: false,
        ..w.plain("op-low")
    };
    assert_eq!(mint(&mut l, &w, &low), Ok(None));
    let mut elsewhere = w.intent_for("op-6");
    elsewhere.target = "https://other.example/mcp".into();
    w.put(&elsewhere);
    let elsewhere = MintCall {
        target: "https://other.example/mcp",
        ..w.plain("op-6")
    };
    assert_eq!(mint(&mut l, &w, &elsewhere), Ok(None));

    // "Not sent" is not a resolution of a call that was sent. A real
    // resolution closes the operation and lifts the hold.
    assert_eq!(
        l.settle("op-1", Outcome::NotSent),
        Err(SettleError::Conflict)
    );
    l.settle("op-1", Outcome::Committed).unwrap();
    assert_eq!(mint(&mut l, &w, &w.plain("op-2")), Ok(None));
}

#[test]
fn an_operation_that_never_answered_holds_once_its_deadline_passes() {
    let mut w = World::new();
    let mut l = ledger_without_limits();
    let due = MintCall {
        deadline_ms: NOW - 1,
        ..w.plain("op-1")
    };
    // Minted, sent, and no outcome ever recorded.
    assert_eq!(mint(&mut l, &w, &due), Ok(None));
    w.other("op-5");
    let other = w.as_other(w.plain("op-5"));
    assert_eq!(
        mint(&mut l, &w, &other),
        Err(MintRefusal::Held(MintHold::UnresolvedUnknown {
            op_id: "op-1".to_owned()
        }))
    );
}

#[test]
fn a_refused_mint_changes_nothing_except_voiding_a_mismatched_approval() {
    // The limit refuses after the approval checked out: the ticket is still
    // approved, so the person's approval is not spent on a call that never
    // went out.
    let w = World::new();
    let mut l = ledger();
    l.open_totals("acme", RunningTotals::new());
    let big = MintCall {
        spend: Some(Spend {
            amount: 100_001,
            currency: "EUR",
            role: ClusterRole::Home,
        }),
        ..w.call("op-1")
    };
    assert_eq!(
        mint(&mut l, &w, &big),
        Err(MintRefusal::Limit(LimitError::CeilingExceeded))
    );
    assert_eq!(ticket_state(&mut l), TicketState::Approved);
    assert_eq!(spent(&l, &w), 0);

    // Revoked: nothing is redeemed or reserved.
    let revoked = MintCall {
        revoked: true,
        ..w.call("op-1")
    };
    assert_eq!(mint(&mut l, &w, &revoked), Err(MintRefusal::Revoked));
    assert_eq!(ticket_state(&mut l), TicketState::Approved);

    // An approval is required and none is presented.
    let unapproved = MintCall {
        approval: None,
        ..w.call("op-1")
    };
    assert_eq!(
        mint(&mut l, &w, &unapproved),
        Err(MintRefusal::ApprovalRequired)
    );

    // A ticket nobody registered.
    let stranger = [9_u8; 32];
    let forged = MintCall {
        approval: Some(PresentedApproval {
            ticket_nonce: &stranger,
            h: &w.h,
            preview_now: None,
        }),
        ..w.call("op-1")
    };
    assert_eq!(mint(&mut l, &w, &forged), Err(MintRefusal::UnknownTicket));
    assert_eq!(spent(&l, &w), 0);

    // An approval over another request voids the ticket (rule 11), and that
    // write is kept although the mint is refused.
    let wrong_h = sha256(b"not the approved request");
    let mismatched = MintCall {
        approval: Some(PresentedApproval {
            ticket_nonce: &NONCE,
            h: &wrong_h,
            preview_now: None,
        }),
        ..w.call("op-1")
    };
    assert_eq!(
        mint(&mut l, &w, &mismatched),
        Err(MintRefusal::Approval(ApprovalError::Voided))
    );
    assert!(matches!(ticket_state(&mut l), TicketState::Voided(_)));
    assert_eq!(
        mint(&mut l, &w, &w.call("op-1")),
        Err(MintRefusal::Approval(ApprovalError::Voided))
    );
    assert_eq!(spent(&l, &w), 0);
}

#[test]
fn outcomes_release_or_keep_the_reservation() {
    let mut w = World::new();
    let mut l = ledger();
    assert_eq!(mint(&mut l, &w, &w.spend_only("op-1")), Ok(None));
    // A second payment to another payee: 600.00 + 600.00 is over 1,000.00.
    w.other("op-2");
    let second = w.as_other(w.spend_only("op-2"));
    assert_eq!(
        mint(&mut l, &w, &second),
        Err(MintRefusal::Limit(LimitError::CeilingExceeded))
    );
    // The first call never left: its reservation is released, and the
    // refused operation may now mint.
    l.settle("op-1", Outcome::NotSent).unwrap();
    assert_eq!(spent(&l, &w), 0);
    assert_eq!(mint(&mut l, &w, &second), Ok(None));
    // Sent with no answer: still counted.
    l.settle("op-2", Outcome::Unknown).unwrap();
    assert_eq!(spent(&l, &w), 60_000);
    // Resolved as rejected: released.
    l.settle("op-2", Outcome::Rejected).unwrap();
    assert_eq!(spent(&l, &w), 0);
    assert_eq!(
        l.settle("op-2", Outcome::Committed),
        Err(SettleError::Conflict)
    );
    assert_eq!(
        l.settle("op-x", Outcome::Committed),
        Err(SettleError::UnknownOp)
    );
}

#[test]
fn missing_or_unrebuilt_totals_are_an_outage() {
    let w = World::new();
    let mut l = ledger();
    // globex has a limit on the tool, and no totals open on this cluster.
    l.set_limit("globex", TOOL, daily());
    let spend_only = MintCall {
        approval_required: false,
        approval: None,
        tenant: "globex",
        ..w.call("op-1")
    };
    let e = mint(&mut l, &w, &spend_only).unwrap_err();
    assert_eq!(e, MintRefusal::TotalsUnavailable);
    assert!(e.is_dependency());

    l.open_totals("acme", RunningTotals::awaiting_rebuild());
    let e = mint(&mut l, &w, &w.call("op-1")).unwrap_err();
    assert_eq!(e, MintRefusal::Limit(LimitError::NotRebuilt));
    assert!(e.is_dependency());
    // The approval was not spent on the outage.
    assert_eq!(ticket_state(&mut l), TicketState::Approved);
}

#[test]
fn a_ticket_nonce_registers_once() {
    let w = World::new();
    let mut l = ledger();
    assert!(matches!(
        l.register_ticket(approved_ticket()),
        Err(ApprovalError::Invalid(_))
    ));
    // The stored ticket was not replaced by the newcomer.
    let h = w.h;
    assert_eq!(mint(&mut l, &w, &w.call("op-1")), Ok(Some(h)));
}

#[test]
fn the_open_operation_keeps_the_shape_and_deadline_the_wal_does_not_hold() {
    // Regression: the mint compared the shape digest with the durable
    // intent and took the deadline from it, but an intent receipt carries
    // neither, so every recorded mint against a real WAL was refused.
    let mut w = World::new();
    let mut l = ledger_without_limits();
    let r = &w.wal.receipts["op-1"];
    assert_eq!(r.event, Event::DispatchIntent);
    let h = w.h;
    assert_eq!(mint(&mut l, &w, &w.call("op-1")), Ok(Some(h)));
    // The shape came from the call: the same request under another
    // operation is a possible duplicate, not a past-deadline hold.
    assert_eq!(
        mint(&mut l, &w, &w.plain("op-2")),
        Err(MintRefusal::Held(MintHold::PossibleDuplicate {
            op_id: "op-1".to_owned()
        }))
    );
    // The deadline came from the call: a different request to the target
    // mints before it and is held after it.
    w.other("op-5");
    let other = w.as_other(w.plain("op-5"));
    assert_eq!(
        l.mint(&other, &w.wal, &|_| true, NOW + 30_000)
            .map(|g| g.approval),
        Ok(None)
    );
    w.other("op-6");
    let late = w.as_other(w.plain("op-6"));
    assert_eq!(
        l.mint(&late, &w.wal, &|_| true, NOW + 30_001)
            .map(|g| g.approval),
        Err(MintRefusal::Held(MintHold::UnresolvedUnknown {
            op_id: "op-1".to_owned()
        }))
    );
}

#[test]
fn a_far_deadline_holds_no_later_than_the_token_could_live() {
    // A caller that names a deadline an hour away cannot delay, past the
    // token's lifetime, the hold that a call with no answer puts on its
    // target.
    let mut w = World::new();
    let mut l = ledger_without_limits();
    let far = MintCall {
        deadline_ms: NOW + 60 * MIN,
        ..w.plain("op-1")
    };
    assert_eq!(mint(&mut l, &w, &far), Ok(None));
    w.other("op-5");
    let other = w.as_other(w.plain("op-5"));
    let at = |l: &mut MintLedger, now| l.mint(&other, &w.wal, &|_| true, now).map(|g| g.approval);
    let lifetime = tatarus_token::MAX_TOKEN_LIFETIME_SECS * 1000;
    assert_eq!(
        at(&mut l, NOW + lifetime + 1),
        Err(MintRefusal::Held(MintHold::UnresolvedUnknown {
            op_id: "op-1".to_owned()
        }))
    );
    assert_eq!(at(&mut l, NOW + lifetime), Ok(None));
}

#[test]
fn only_a_complete_intent_receipt_is_a_durable_intent() {
    let w = World::new();
    let full = receipt(&w.intent_for("op-1"));
    let intent = DurableIntent::from_receipt(&full).unwrap();
    assert_eq!(
        (intent.request_digest, intent.revocation_list_seq),
        (w.request.prefixed(), 7)
    );
    let mut outcome = full.clone();
    outcome.event = Event::DispatchOutcome;
    assert_eq!(DurableIntent::from_receipt(&outcome), None);
    let mut no_digest = full.clone();
    no_digest.request_digest = None;
    assert_eq!(DurableIntent::from_receipt(&no_digest), None);
    let mut no_entry = full;
    no_entry.registry_entry_version = None;
    assert_eq!(DurableIntent::from_receipt(&no_entry), None);
}

#[test]
fn a_limited_tool_must_name_its_amount() {
    // The split attack's cheapest form is to leave the amount out. The
    // ledger, not the call, says the tool is limited, so a call that names
    // no amount is refused, and the refusal changes nothing.
    let w = World::new();
    let mut l = ledger();
    let e = mint(&mut l, &w, &w.plain("op-1")).unwrap_err();
    assert_eq!(e, MintRefusal::SpendRequired);
    // A refusal (403), not an outage (503).
    assert!(!e.is_dependency());
    // Calling the tool low-impact does not skip its limit.
    let low = MintCall {
        high_impact: false,
        ..w.plain("op-low")
    };
    assert_eq!(mint(&mut l, &w, &low), Err(MintRefusal::SpendRequired));
    // An approved call that names no amount is refused before the approval
    // is spent.
    let approved = MintCall {
        spend: None,
        ..w.call("op-2")
    };
    assert_eq!(mint(&mut l, &w, &approved), Err(MintRefusal::SpendRequired));
    assert_eq!(ticket_state(&mut l), TicketState::Approved);
    assert_eq!(spent(&l, &w), 0);
    // Nothing was logged: the same operation mints once it names its amount.
    assert_eq!(mint(&mut l, &w, &w.spend_only("op-1")), Ok(None));
    assert_eq!(spent(&l, &w), 60_000);
    l.settle("op-1", Outcome::Committed).unwrap();
    // A limit is the tenant's: another tenant with no limit on the tool, and
    // no totals on this cluster, is not refused for naming no amount.
    let globex = MintCall {
        tenant: "globex",
        ..w.plain("op-3")
    };
    assert_eq!(mint(&mut l, &w, &globex), Ok(None));
}

#[test]
fn an_amount_reserves_only_against_a_limit_the_ledger_holds() {
    let mut w = World::new();
    let mut l = ledger();
    // A refund names an amount, and acme has no limit on refunds: nothing is
    // reserved, and the totals of the limited tool are untouched.
    let mut refund = w.intent_for("op-7");
    refund.tool_name = "payments.refund".into();
    w.put(&refund);
    let refund = MintCall {
        tool_name: "payments.refund",
        ..w.spend_only("op-7")
    };
    assert_eq!(mint(&mut l, &w, &refund), Ok(None));
    assert_eq!(spent(&l, &w), 0);
    l.settle("op-7", Outcome::Committed).unwrap();
    assert_eq!(spent(&l, &w), 0);
    // Naming an amount makes the call recorded: it needs a durable intent.
    let unrecorded = MintCall {
        high_impact: false,
        tool_name: "payments.refund",
        ..w.spend_only("op-8")
    };
    assert_eq!(mint(&mut l, &w, &unrecorded), Err(MintRefusal::NoIntent));
    // An amount in another currency is not added to the limit's total.
    let dollars = MintCall {
        spend: Some(Spend {
            amount: 60_000,
            currency: "USD",
            role: ClusterRole::Home,
        }),
        ..w.spend_only("op-1")
    };
    assert_eq!(
        mint(&mut l, &w, &dollars),
        Err(MintRefusal::Limit(LimitError::CurrencyMismatch))
    );
    assert_eq!(spent(&l, &w), 0);
}
