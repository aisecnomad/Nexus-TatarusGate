//! `CC-SWARM-036`: the Token Service holds a dispatch intent only when the Receipt WAL's reader
//! verified it. The intent is the request a mint under cumulative limits is checked against, so
//! it must be one an enforcement point signed, and not a value a caller made.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::wal::{HOUR, MINUTE, ReceiptWal, attested_intent, engine, intent, op};
use support::{Phase1World, T0, cnf_for, pod, service_root, spiffe};
use tatarus_core::{ResourceUri, Sha256Digest, Subject, Txn, UserHandle};
use tatarus_token::MintError as CoreMintError;
use tatarus_token_service::{
    IntentRegistration, MAX_INTENT_CALL_WINDOW, MintError, RevocationSet, RootMintRequest,
    TokenService,
};
use tatarus_wal::server::MAX_STATEMENT_SKEW;
use tatarus_wal::statement::DispatchIntent;

fn held(svc: &TokenService) -> usize {
    svc.store_size().intents
}

#[test]
fn an_intent_an_enforcement_point_signed_is_held() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    let read = attested_intent(&world, intent(&engine(), 1, now));
    assert_eq!(
        svc.register_durable_intent(&read, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 1);
}

/// What the function takes exists only for a record the reader kept. A workload with a good
/// node audit key and no grant to write intents signs one: the record verifies, the reader
/// refuses it, and there is nothing to give the Token Service.
#[test]
fn an_intent_from_a_workload_that_may_not_write_intents_never_reaches_the_service() {
    let world = Phase1World::new();
    let agent = spiffe("finance", "specialist-agent");
    let now = T0.plus(MINUTE);

    let (intents, refused) = ReceiptWal::new(&world).read(&agent, intent(&agent, 1, now));
    assert!(intents.is_empty());
    assert_eq!(refused.len(), 1);
}

#[test]
fn the_first_intent_for_an_operation_is_the_one_held() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);

    assert_eq!(
        svc.register_durable_intent(&wal.attest(first.clone()), now),
        Ok(IntentRegistration::Stored)
    );
    // A reader that meets the record again changes nothing.
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first.clone()), now),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A second intent for the operation does not take the first one's place, whatever it
    // differs in: a mint stays checked against the record that was written first. That holds
    // for the fields a mint compares, and for one it does not.
    let rivals = [
        DispatchIntent {
            request_digest: Sha256Digest::from_bytes([99; 32]),
            ..first.clone()
        },
        DispatchIntent {
            txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0002").unwrap(),
            ..first.clone()
        },
        DispatchIntent {
            sub: Subject::User(UserHandle::from_bytes([8; 8])),
            ..first.clone()
        },
        DispatchIntent {
            actor: spiffe("finance", "other-agent"),
            ..first.clone()
        },
        DispatchIntent {
            target: ResourceUri::parse("https://ledger.internal/mcp").unwrap(),
            ..first.clone()
        },
        DispatchIntent {
            high_impact: false,
            ..first.clone()
        },
        DispatchIntent {
            registry_version: 4,
            ..first.clone()
        },
    ];
    for rival in rivals {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(rival.clone()), now),
            Err(MintError::ConflictingIntent(op(1))),
            "{rival:?}"
        );
    }
    // The same statement under another key is another record. A Receipt WAL replica refuses
    // it for the same reason: an operation has one intent record.
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, first.clone()), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Ok(IntentRegistration::AlreadyHeld)
    );
}

#[test]
fn an_intent_is_kept_one_call_window_past_its_deadline_and_then_dropped() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    // Two intents whose calls end a minute from now, and one that ends a minute after that.
    for n in [1, 2] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(intent(&engine(), n, now)), now),
            Ok(IntentRegistration::Stored)
        );
    }
    let later = wal.attest(intent(&engine(), 3, now.plus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&later, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 3);

    // Once a call's deadline has passed nothing may be minted for it, and the service says so
    // for the record it holds and for one it meets for the first time. Both stay on record,
    // so that a second intent for their operation is still refused.
    let deadline = now.plus(MINUTE);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(intent(&engine(), 1, now)), deadline),
        Ok(IntentRegistration::Expired)
    );
    let stale = wal.attest(intent(&engine(), 4, now.minus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&stale, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(
        svc.register_durable_intent(&later, deadline),
        Ok(IntentRegistration::AlreadyHeld)
    );
    assert_eq!(held(&svc), 4);

    // One call window after a deadline, every intent that could contradict it has a deadline
    // that has passed too, and the record is dropped. The one still inside its window stays.
    let forgotten = deadline.plus(MAX_INTENT_CALL_WINDOW);
    assert_eq!(
        svc.register_durable_intent(&later, forgotten),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&later, forgotten.plus(MINUTE)),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 0);
}

#[test]
fn a_second_intent_written_before_the_first_ones_deadline_is_never_held() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);
    let deadline = first.call_deadline;
    // Written at the same moment, for another request, with the longest window an intent may
    // have: the rival with the best chance of outliving the first.
    let rival = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW),
        ..first.clone()
    };
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Ok(IntentRegistration::Stored)
    );

    // While the first is in flight, after its deadline, and up to the moment it is dropped.
    let last_moment = deadline
        .plus(MAX_INTENT_CALL_WINDOW)
        .minus(Duration::from_millis(1));
    for at in [now, deadline, deadline.plus(MINUTE), last_moment] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(rival.clone()), at),
            Err(MintError::ConflictingIntent(op(1))),
            "at {at:?}"
        );
    }
    // From then on the rival's own deadline has passed: nothing may be minted for it. It is
    // on record only so that yet another intent for the operation is refused.
    assert_eq!(
        svc.register_durable_intent(&wal.attest(rival), deadline.plus(MAX_INTENT_CALL_WINDOW)),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
}

/// A reader that starts at the beginning of the log meets intents whose calls ended before
/// the service started. They are on record all the same.
#[test]
fn an_intent_first_read_after_its_deadline_still_refuses_a_second_for_its_operation() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let written = T0.plus(MINUTE);
    let first = intent(&engine(), 1, written);
    let rival = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        call_deadline: written.plus(HOUR),
        ..first.clone()
    };

    let now = first.call_deadline.plus(MINUTE);
    assert_eq!(
        svc.register_durable_intent(&wal.attest(first), now),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(
        svc.register_durable_intent(&wal.attest(rival), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
}

#[test]
fn an_intent_with_a_window_no_enforcement_point_writes_is_refused() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let millisecond = Duration::from_millis(1);

    // The longest window, and the furthest ahead of this service's clock, are both taken.
    let longest = DispatchIntent {
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW),
        ..intent(&engine(), 1, now)
    };
    let ahead = intent(&engine(), 2, now.plus(MAX_STATEMENT_SKEW));
    for taken in [longest, ahead] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(taken), now),
            Ok(IntentRegistration::Stored)
        );
    }

    // One millisecond more is not: a deadline further out than any call may run, a deadline
    // that is not after the intent's own time, and a time further ahead than a replica would
    // have stored.
    let too_long = DispatchIntent {
        call_deadline: now.plus(MAX_INTENT_CALL_WINDOW).plus(millisecond),
        ..intent(&engine(), 3, now)
    };
    let no_window = DispatchIntent {
        call_deadline: now.plus(MINUTE),
        ..intent(&engine(), 4, now.plus(MINUTE))
    };
    let from_the_future = intent(&engine(), 5, now.plus(MAX_STATEMENT_SKEW).plus(millisecond));
    for (n, refused) in [(3, too_long), (4, no_window), (5, from_the_future)] {
        assert_eq!(
            svc.register_durable_intent(&wal.attest(refused), now),
            Err(MintError::IntentOutsideCallWindow(op(n)))
        );
    }
    assert_eq!(held(&svc), 2);
}

/// A dispatch intent names its tree. A root mint is what opens the tree, so no intent can be
/// on record for a call it would mint a token for, and it mints none: also not when an
/// intent for the operation is held, since that one names another tree.
#[test]
fn a_root_mint_that_names_an_operation_is_refused_and_opens_no_tree() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let statement = intent(&engine(), 1, T0);
    let named = (statement.operation_id.clone(), statement.request_digest);
    let request = |operation_binding| RootMintRequest {
        operation_binding,
        ..service_root(
            &world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "specialist-agent",
            &["a2a:invoke"],
        )
    };
    let mint = |svc: &mut TokenService, binding| {
        svc.mint_root(request(binding), &world.roots, &RevocationSet::new(), T0)
    };

    assert_eq!(
        mint(&mut svc, Some(named.clone())).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, statement), T0),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(
        mint(&mut svc, Some(named)).err(),
        Some(MintError::CoreMint(CoreMintError::NoIntent))
    );
    assert_eq!(svc.store_size().trees, 0);

    // The same request with no operation is minted, so the refusal was for the operation.
    assert!(mint(&mut svc, None).is_ok());
    assert_eq!(svc.store_size().trees, 1);
}
