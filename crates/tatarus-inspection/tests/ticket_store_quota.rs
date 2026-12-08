//! `PendingAuditTicketStore` isolation and resource bounds: one delegation
//! transaction cannot exhaust the shared store, and held request bytes are bounded.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{Clock, ManualClock, TicketId, Txn, UnixMillis};
use tatarus_inspection::router::{DEFAULT_MAX_PENDING_TICKETS_PER_TXN, MAX_TICKET_REQUEST_BYTES};
use tatarus_inspection::{
    DEFAULT_MAX_PENDING_TICKETS, DEFAULT_PENDING_TICKET_TTL, PendingAuditTicket,
    PendingAuditTicketStore, RouterError,
};

fn ticket_id(n: u32) -> TicketId {
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&n.to_be_bytes());
    TicketId::from_random(raw)
}

fn txn(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn mint(clock: &ManualClock, id: u32, txn: &Txn, len: usize) -> PendingAuditTicket {
    PendingAuditTicket::mint(
        ticket_id(id),
        txn.clone(),
        vec![0x5A; len],
        clock.now(),
        DEFAULT_PENDING_TICKET_TTL,
    )
    .unwrap()
}

#[test]
fn one_txn_cannot_fill_the_store_and_starve_other_txns() {
    let clock = ManualClock::new(UnixMillis(10_000));
    let mut store = PendingAuditTicketStore::default();
    let noisy = txn(0xA1);
    let quiet = txn(0xB2);

    let mut accepted = 0u32;
    for id in 0..u32::try_from(DEFAULT_MAX_PENDING_TICKETS).unwrap() {
        if store.insert(&clock, mint(&clock, id, &noisy, 8)).is_ok() {
            accepted += 1;
        }
    }
    assert!(
        usize::try_from(accepted).unwrap() < DEFAULT_MAX_PENDING_TICKETS,
        "a single txn filled the whole store"
    );

    store
        .insert(&clock, mint(&clock, 1_000_000, &quiet, 8))
        .expect("another txn must still be able to insert");
}

#[test]
fn per_txn_quota_rejects_the_next_ticket_while_other_txns_proceed() {
    let clock = ManualClock::new(UnixMillis(10_000));
    let mut store = PendingAuditTicketStore::default();
    let noisy = txn(0xA1);
    let quiet = txn(0xB2);

    for id in 0..u32::try_from(DEFAULT_MAX_PENDING_TICKETS_PER_TXN).unwrap() {
        store.insert(&clock, mint(&clock, id, &noisy, 8)).unwrap();
    }
    assert_eq!(
        store.insert(&clock, mint(&clock, 10_000, &noisy, 8)),
        Err(RouterError::TicketTxnQuotaExceeded {
            max_per_txn: DEFAULT_MAX_PENDING_TICKETS_PER_TXN
        })
    );
    store
        .insert(&clock, mint(&clock, 20_000, &quiet, 8))
        .unwrap();
}

#[test]
fn per_txn_quota_is_released_when_tickets_expire() {
    let clock = ManualClock::new(UnixMillis(10_000));
    let mut store = PendingAuditTicketStore::with_limits(64, 2, 1 << 20);
    let a = txn(0xA1);
    store.insert(&clock, mint(&clock, 1, &a, 8)).unwrap();
    store.insert(&clock, mint(&clock, 2, &a, 8)).unwrap();
    assert!(store.insert(&clock, mint(&clock, 3, &a, 8)).is_err());

    clock.advance(DEFAULT_PENDING_TICKET_TTL + Duration::from_secs(1));
    store
        .insert(&clock, mint(&clock, 4, &a, 8))
        .expect("expired tickets no longer count against the quota");
    assert_eq!(store.len(), 1);
}

#[test]
fn mint_rejects_oversize_requests_and_accepts_the_limit() {
    let clock = ManualClock::new(UnixMillis(10_000));
    let mint_len = |len: usize| {
        PendingAuditTicket::mint(
            ticket_id(1),
            txn(1),
            vec![0u8; len],
            clock.now(),
            DEFAULT_PENDING_TICKET_TTL,
        )
    };
    assert_eq!(
        mint_len(MAX_TICKET_REQUEST_BYTES + 1).unwrap_err(),
        RouterError::TicketRequestTooLarge {
            len: MAX_TICKET_REQUEST_BYTES + 1,
            max: MAX_TICKET_REQUEST_BYTES,
        }
    );
    assert!(mint_len(MAX_TICKET_REQUEST_BYTES).is_ok());
}

#[test]
fn retained_bytes_budget_bounds_memory_across_rotating_txns() {
    let clock = ManualClock::new(UnixMillis(10_000));
    // Per-txn quota of 1 cannot be bypassed by rotating txns: the byte budget stops it.
    let mut store = PendingAuditTicketStore::with_limits(1_000, 1, 4_096);
    let mut accepted = 0usize;
    let mut last_err = None;
    for n in 0..64u32 {
        let t = Txn::from_random([u8::try_from(n).unwrap(); 16]);
        match store.insert(&clock, mint(&clock, n, &t, 1_024)) {
            Ok(()) => accepted += 1,
            Err(e) => last_err = Some(e),
        }
    }
    assert!(
        accepted <= 4,
        "accepted {accepted} 1 KiB tickets in a 4 KiB budget"
    );
    assert_eq!(
        last_err,
        Some(RouterError::TicketBytesBudgetExceeded { max_bytes: 4_096 })
    );
}

#[test]
fn reused_buffers_with_slack_are_charged_for_their_length_not_their_capacity() {
    let clock = ManualClock::new(UnixMillis(10_000));
    // 64 tickets of 16 bytes each fit in a 4 KiB budget; a 1 MiB reused buffer
    // must not be charged as 1 MiB when only 16 bytes are held.
    let mut store = PendingAuditTicketStore::with_limits(1_000, 1, 4_096);
    for n in 0..64u32 {
        let mut buffer = Vec::with_capacity(1 << 20);
        buffer.extend_from_slice(&[0x5A; 16]);
        let t = Txn::from_random([u8::try_from(n).unwrap(); 16]);
        let ticket = PendingAuditTicket::mint(
            ticket_id(n),
            t,
            buffer,
            clock.now(),
            DEFAULT_PENDING_TICKET_TTL,
        )
        .unwrap();
        store
            .insert(&clock, ticket)
            .unwrap_or_else(|e| panic!("ticket {n} refused: {e:?}"));
    }
}

#[test]
fn zero_limits_refuse_every_ticket() {
    let clock = ManualClock::new(UnixMillis(10_000));
    let t = txn(0xC3);
    let mut no_tickets = PendingAuditTicketStore::with_limits(0, 16, 1 << 20);
    assert_eq!(
        no_tickets.insert(&clock, mint(&clock, 1, &t, 8)),
        Err(RouterError::TicketStoreFull { max_tickets: 0 })
    );
    let mut no_per_txn = PendingAuditTicketStore::with_limits(8, 0, 1 << 20);
    assert_eq!(
        no_per_txn.insert(&clock, mint(&clock, 2, &t, 8)),
        Err(RouterError::TicketTxnQuotaExceeded { max_per_txn: 0 })
    );
    let mut no_bytes = PendingAuditTicketStore::with_limits(8, 8, 0);
    assert_eq!(
        no_bytes.insert(&clock, mint(&clock, 3, &t, 8)),
        Err(RouterError::TicketBytesBudgetExceeded { max_bytes: 0 })
    );
    // An empty request charges nothing, so only the zero budget itself refuses it.
    assert_eq!(
        no_bytes.insert(&clock, mint(&clock, 4, &t, 0)),
        Err(RouterError::TicketBytesBudgetExceeded { max_bytes: 0 })
    );
}
