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

use tatarus_approval::{
    ActionClass, ApprovalError, ApprovalSubject, ApproverSpec, ApproverStanding, EntryCodeKey,
    HoldingRule, PrincipalKind, Ticket, TicketSpec, TicketState, VerifiedAssertion, shape_digest,
};
use tatarus_canon::{Limits, parse};
use tatarus_crypto::{MasterKey, Sha256Digest, sha256};
use tatarus_receipt::{DispatchIntent, MintHold, Outcome};
use tatarus_token::{
    Ceiling, ClusterRole, IntentLog, IntentLogUnavailable, LimitError, LimitRule, MintCall,
    MintLedger, MintRefusal, PresentedApproval, RunningTotals, SettleError, Spend,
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
    let assertion = VerifiedAssertion {
        challenge_id: challenge,
        h: t.h(),
        approver: "usr_cfo".to_owned(),
        approver_kind: PrincipalKind::Human,
        rule_id: "fin::over-limit".to_owned(),
        // Financial tickets are approved in entry mode.
        entry_code: Some(key.code(&t.h()).to_string()),
    };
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

/// 1,000.00 per user and per agent over a day.
fn daily() -> LimitRule {
    let c = Ceiling {
        amount: 100_000,
        window_ms: 24 * 60 * MIN,
    };
    LimitRule::new("payments::daily", "EUR", c, c).unwrap()
}

/// The Receipt WAL as the Token Service sees it.
#[derive(Default)]
struct Wal {
    intents: HashMap<String, DispatchIntent>,
    down: Cell<bool>,
}

impl IntentLog for Wal {
    fn durable_intent(&self, op_id: &str) -> Result<Option<DispatchIntent>, IntentLogUnavailable> {
        if self.down.get() {
            return Err(IntentLogUnavailable);
        }
        Ok(self.intents.get(op_id).cloned())
    }
}

/// One edit to an intent.
type Change = Box<dyn Fn(&mut DispatchIntent)>;

struct World {
    wal: Wal,
    rule: LimitRule,
    tool_pin: Sha256Digest,
    shape: Sha256Digest,
    other_shape: Sha256Digest,
    h: Sha256Digest,
    chain: Vec<String>,
}

fn ledger() -> MintLedger {
    let mut ledger = MintLedger::new();
    ledger.register_ticket(approved_ticket()).unwrap();
    ledger.open_totals("acme", RunningTotals::new());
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
            other_shape: sha256(b"another request"),
            h,
            chain: subject().actor_chain,
        };
        for op in ["op-1", "op-2", "op-3", "op-4"] {
            w.put(w.intent_for(op));
        }
        w
    }

    /// The durable intent the Engine wrote for `call(op)`, due in 30 s.
    fn intent_for(&self, op: &str) -> DispatchIntent {
        DispatchIntent {
            op_id: op.to_owned(),
            txn: "del-0001".to_owned(),
            target: TARGET.to_owned(),
            tool_name: "payments.transfer".to_owned(),
            tool_pin: self.tool_pin.prefixed(),
            request_digest: sha256(b"canonical request").prefixed(),
            shape_digest: self.shape.prefixed(),
            idempotency_key: Some("idem-1".to_owned()),
            registry_entry_version: 1,
            bundle_version: 42,
            revocation_list_seq: 7,
            deadline_ms: NOW + 30_000,
        }
    }

    fn put(&mut self, intent: DispatchIntent) {
        self.wal.intents.insert(intent.op_id.clone(), intent);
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
            idempotency_key: Some("idem-1"),
            policy_bundle_version: "42",
            high_impact: true,
            approval_required: true,
            approval: Some(PresentedApproval {
                ticket_nonce: &NONCE,
                h: &self.h,
                preview_now: None,
            }),
            spend: Some(Spend {
                rule: &self.rule,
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

    /// A recorded high-impact call with no approval and no spend.
    fn plain<'a>(&'a self, op_id: &'a str) -> MintCall<'a> {
        MintCall {
            approval_required: false,
            approval: None,
            spend: None,
            ..self.call(op_id)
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
    // An intent that differs from the request in any field it shares.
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
            "shape",
            Box::new(|i| i.shape_digest = sha256(b"other").prefixed()),
        ),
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
        w.wal.intents.insert("op-5".to_owned(), intent);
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

    // An unrecorded call (not high-impact, no approval, no spend) mints
    // without an intent; the mint log still records it.
    let low = MintCall {
        high_impact: false,
        ..w.plain("op-low")
    };
    assert_eq!(mint(&mut l, &w, &low), Ok(None));
    assert_eq!(mint(&mut l, &w, &low), Err(MintRefusal::AlreadyMinted));
}

#[test]
fn an_open_operation_past_its_deadline_holds_recorded_calls_to_its_target() {
    let mut w = World::new();
    let mut l = ledger();
    // op-1 was due a minute ago.
    let mut due = w.intent_for("op-1");
    due.deadline_ms = NOW - MIN;
    w.put(due);
    assert_eq!(mint(&mut l, &w, &w.plain("op-1")), Ok(None));
    l.settle("op-1", Outcome::Unknown).unwrap();

    let held = Err(MintRefusal::Held(MintHold::UnresolvedUnknown {
        op_id: "op-1".to_owned(),
    }));
    // The same request, and another request to the same target, are held.
    assert_eq!(mint(&mut l, &w, &w.plain("op-2")), held);
    let other_shape = w.other_shape;
    let mut other = w.intent_for("op-5");
    other.shape_digest = other_shape.prefixed();
    w.put(other);
    let other = MintCall {
        shape_digest: &other_shape,
        ..w.plain("op-5")
    };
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
    w.put(elsewhere);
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
    let mut l = ledger();
    let mut due = w.intent_for("op-1");
    due.deadline_ms = NOW - 1;
    w.put(due);
    // Minted, sent, and no outcome ever recorded.
    assert_eq!(mint(&mut l, &w, &w.plain("op-1")), Ok(None));
    let other_shape = w.other_shape;
    let mut other = w.intent_for("op-5");
    other.shape_digest = other_shape.prefixed();
    w.put(other);
    let other = MintCall {
        shape_digest: &other_shape,
        ..w.plain("op-5")
    };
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
            rule: &w.rule,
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
    let other_shape = w.other_shape;
    let mut second = w.intent_for("op-2");
    second.shape_digest = other_shape.prefixed();
    w.put(second);
    let second = MintCall {
        shape_digest: &other_shape,
        ..w.spend_only("op-2")
    };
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
