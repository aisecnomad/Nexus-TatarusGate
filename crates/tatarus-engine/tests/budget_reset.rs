//! A signed window reset clears only the consumption recorded before the new window
//! starts; consumption at or after `new_window_start` that was applied ahead of a
//! reordered reset is kept (`KEY-101`, `KEY-102`, `THR-176`, `CCA-045`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tatarus_core::{PodUid, Subject, Txn, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_engine::{
    BudgetKey, BudgetLedger, OutageShare, sign_consume_event, sign_window_reset_event,
};

const T: UnixMillis = UnixMillis(1_800_000_000_000);

fn at(offset_ms: i64) -> UnixMillis {
    UnixMillis(T.0.saturating_add(offset_ms))
}

fn key(pod: Option<&str>) -> BudgetKey {
    BudgetKey {
        tenant_id: "tenant-reset".to_owned(),
        subject: Subject::parse("usr_00000000000000aa").unwrap(),
        pod: pod.map(|p| PodUid::parse(p).unwrap()),
    }
}

struct Fixture {
    ledger: BudgetLedger,
    authority: SigningKey,
    node: SigningKey,
}

fn fixture() -> Fixture {
    let authority = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let node = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let mut ledger = BudgetLedger::default();
    ledger.set_authority_key(authority.public_key().clone());
    ledger.enroll_node(node.public_key().clone());
    Fixture {
        ledger,
        authority,
        node,
    }
}

impl Fixture {
    fn consume(&mut self, k: &BudgetKey, units: u64, recorded_at: UnixMillis) {
        let event = sign_consume_event(&self.node, k.clone(), units, recorded_at).unwrap();
        self.ledger.apply_signed_consume(&event).unwrap();
    }

    fn reset(&mut self, k: &BudgetKey, new_window_start: UnixMillis) {
        let event = sign_window_reset_event(&self.authority, k.clone(), new_window_start).unwrap();
        self.ledger.apply_signed_window_reset(&event).unwrap();
    }
}

#[test]
fn reset_keeps_consumption_recorded_after_the_new_window_start() {
    let mut f = fixture();
    let k = key(None);
    f.consume(&k, 40, at(-10));
    f.consume(&k, 70, at(10));
    // The authority reset for window start `T` is delivered after both consumptions.
    f.reset(&k, T);
    assert_eq!(
        f.ledger.total_used(&k),
        70,
        "only the consumption before the new window is cleared"
    );
}

#[test]
fn reset_clears_everything_recorded_before_the_new_window_start() {
    let mut f = fixture();
    let k = key(None);
    f.consume(&k, 40, at(-10_000));
    f.consume(&k, 5, at(-1));
    f.reset(&k, T);
    assert_eq!(f.ledger.total_used(&k), 0);
    // Consumption at exactly the window start belongs to the new window.
    f.consume(&k, 9, T);
    assert_eq!(f.ledger.total_used(&k), 9);
}

#[test]
fn reset_keeps_a_local_settlement_reserved_at_or_after_the_new_window_start() {
    let mut f = fixture();
    let k = key(None);
    let txn = Txn::parse("del-00000000-0000-4000-8000-000000000501").unwrap();
    let before = f
        .ledger
        .reserve(&k, &txn, 30, OutageShare::CONNECTED, at(-10))
        .unwrap();
    assert!(f.ledger.settle(&k, before, 30));
    let after = f
        .ledger
        .reserve(&k, &txn, 20, OutageShare::CONNECTED, at(10))
        .unwrap();
    assert!(f.ledger.settle(&k, after, 25));
    f.reset(&k, T);
    assert_eq!(f.ledger.total_used(&k), 25);
}

#[test]
fn identity_reset_clears_pod_ledgers_by_time_too() {
    let mut f = fixture();
    let identity = key(None);
    let pod = key(Some("pod-a"));
    f.consume(&pod, 11, at(-10));
    f.consume(&pod, 13, at(10));
    f.reset(&identity, T);
    assert_eq!(f.ledger.total_used(&pod), 13);
    assert_eq!(f.ledger.total_used(&identity), 13);
}

#[test]
fn reset_with_a_stale_start_is_still_refused_and_keeps_all_consumption() {
    let mut f = fixture();
    let k = key(None);
    f.reset(&k, at(1_000));
    f.consume(&k, 8, at(2_000));
    let stale = sign_window_reset_event(&f.authority, k.clone(), at(500)).unwrap();
    assert!(f.ledger.apply_signed_window_reset(&stale).is_err());
    assert_eq!(f.ledger.total_used(&k), 8);
}
