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

use support::wal::{MINUTE, ReceiptWal, attested_intent, engine, intent, op};
use support::{Phase1World, T0, spiffe};
use tatarus_core::{Sha256Digest, Txn};
use tatarus_token_service::{IntentRegistration, MintError, TokenService};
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
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);
    let first = intent(&engine(), 1, now);

    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, first.clone()), now),
        Ok(IntentRegistration::Stored)
    );
    // A reader that meets the record again, or the same intent signed again, changes nothing.
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, first.clone()), now),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A second intent for the operation, for another request, does not take the first one's
    // place: a mint stays checked against the request that was written first.
    let other_request = DispatchIntent {
        request_digest: Sha256Digest::from_bytes([99; 32]),
        ..first.clone()
    };
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, other_request), now),
        Err(MintError::ConflictingIntent(op(1)))
    );
    // Nor does one for another tree, user, caller or target, or one that is not high-impact.
    let other_tree = DispatchIntent {
        txn: Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0002").unwrap(),
        ..first.clone()
    };
    let not_high_impact = DispatchIntent {
        high_impact: false,
        ..first.clone()
    };
    for other in [other_tree, not_high_impact] {
        assert_eq!(
            svc.register_durable_intent(&attested_intent(&world, other), now),
            Err(MintError::ConflictingIntent(op(1)))
        );
    }
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&attested_intent(&world, first), now),
        Ok(IntentRegistration::AlreadyHeld)
    );
}

#[test]
fn an_intent_is_held_until_its_call_must_have_ended() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let now = T0.plus(MINUTE);

    // Two intents whose calls end a minute from now, and one that ends a minute after that.
    for n in [1, 2] {
        let read = attested_intent(&world, intent(&engine(), n, now));
        assert_eq!(
            svc.register_durable_intent(&read, now),
            Ok(IntentRegistration::Stored)
        );
    }
    let later = attested_intent(&world, intent(&engine(), 3, now.plus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&later, now),
        Ok(IntentRegistration::Stored)
    );
    assert_eq!(held(&svc), 3);

    // An intent whose deadline has passed is not held: nothing may be minted for it. Offering
    // it drops the two whose deadline has passed too, and keeps the one still in flight.
    let deadline = now.plus(MINUTE);
    let stale = attested_intent(&world, intent(&engine(), 4, now.minus(MINUTE)));
    assert_eq!(
        svc.register_durable_intent(&stale, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
    assert_eq!(
        svc.register_durable_intent(&later, deadline),
        Ok(IntentRegistration::AlreadyHeld)
    );

    // A dropped intent is gone for good: its operation's deadline has passed, so the same
    // record offered again is not held either.
    let again = attested_intent(&world, intent(&engine(), 1, now));
    assert_eq!(
        svc.register_durable_intent(&again, deadline),
        Ok(IntentRegistration::Expired)
    );
    assert_eq!(held(&svc), 1);
}
