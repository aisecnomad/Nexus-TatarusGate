//! The OpenFGA client under the real Gate 5 adapter
//! (`tatarus_relationship::RelationshipAdapter`): what a call that names a
//! record gets when the store answers, changes its answer, or is gone.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{FakeOpenFga, STORE, Script, World, customer, person, task, viewer};
use tatarus_core::{Effect, Namespace, Reason, UnixMillis};
use tatarus_relationship::{
    RelationshipAdapter, RelationshipDenyReason, RelationshipOutcome, RelationshipQuery,
    StoreError, StoreId, TaskId,
};
use tatarus_relationship_openfga::OpenFgaStore;

const T0: UnixMillis = UnixMillis(1_795_478_400_000);

/// One call on a route that requires the check, at `now`.
fn call(
    adapter: &mut RelationshipAdapter,
    store: &mut OpenFgaStore,
    effect: Effect,
    now: UnixMillis,
) -> RelationshipOutcome {
    call_for_task(adapter, store, effect, now, &task())
}

fn call_for_task(
    adapter: &mut RelationshipAdapter,
    store: &mut OpenFgaStore,
    effect: Effect,
    now: UnixMillis,
    task_id: &TaskId,
) -> RelationshipOutcome {
    let tenant = Namespace::parse("finance").unwrap();
    let store_id = StoreId::parse(STORE).unwrap();
    adapter.evaluate(
        &RelationshipQuery {
            tenant: &tenant,
            store_id: &store_id,
            route_requires_check: true,
            subject: &person(),
            relation: &viewer(),
            record: Some(&customer()),
            task_id,
            token_task_scope: None,
            tool_effect: effect,
        },
        store,
        now,
    )
}

/// [`call`], made again, a few times, when the store was too slow for it.
///
/// The check has 50 ms, which a busy machine can miss, and the adapter then
/// answers a read from its cache or refuses the call with a timeout. A test
/// that is about what the store said, and not about a slow store, uses this.
fn settled(
    adapter: &mut RelationshipAdapter,
    store: &mut OpenFgaStore,
    effect: Effect,
    now: UnixMillis,
) -> RelationshipOutcome {
    settled_for_task(adapter, store, effect, now, &task())
}

fn settled_for_task(
    adapter: &mut RelationshipAdapter,
    store: &mut OpenFgaStore,
    effect: Effect,
    now: UnixMillis,
    task_id: &TaskId,
) -> RelationshipOutcome {
    let mut last = call_for_task(adapter, store, effect, now, task_id);
    for _ in 0..7 {
        let slow = match &last {
            RelationshipOutcome::Outage(outage) => outage.detail == StoreError::Timeout,
            RelationshipOutcome::Allowed {
                served_from_cache, ..
            } => *served_from_cache,
            RelationshipOutcome::Skipped { .. } | RelationshipOutcome::Denied { .. } => false,
        };
        if !slow {
            break;
        }
        last = call_for_task(adapter, store, effect, now, task_id);
    }
    last
}

fn connected(world: &World, fake: &FakeOpenFga) -> OpenFgaStore {
    let mut store = world.store_at(fake.address);
    store.probe(Duration::from_secs(10)).unwrap();
    store
}

const ALLOWED: RelationshipOutcome = RelationshipOutcome::Allowed {
    record_in_task_scope: true,
    served_from_cache: false,
};

/// A deny. The adapter reports the record as in the task's record set only
/// when it allows.
fn denied(detail: RelationshipDenyReason) -> RelationshipOutcome {
    RelationshipOutcome::Denied {
        http_status: 403,
        reason: Reason::PolicyDenied,
        detail,
        record_in_task_scope: false,
    }
}

fn outage_of(outcome: &RelationshipOutcome) -> &StoreError {
    let RelationshipOutcome::Outage(outage) = outcome else {
        panic!("not an outage: {outcome:?}");
    };
    assert_eq!(outage.http_status, 503);
    assert_eq!(outage.reason, Reason::DependencyUnavailable);
    assert!(outage.retry_after_secs >= 1);
    &outage.detail
}

#[test]
fn a_relationship_that_is_removed_denies_the_next_call() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);
    let mut adapter = RelationshipAdapter::default();

    for effect in [Effect::ReadOnly, Effect::Additive] {
        assert_eq!(settled(&mut adapter, &mut store, effect, T0), ALLOWED);
    }

    // The relationship is removed. The answer of a moment ago is in the
    // adapter's cache, and the store is up, so it is not what is used: the
    // next call is denied, a read as much as a write.
    fake.remove("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    let later = T0.plus(Duration::from_millis(1));
    for effect in [Effect::ReadOnly, Effect::Additive] {
        assert_eq!(
            settled(&mut adapter, &mut store, effect, later),
            denied(RelationshipDenyReason::NoUserRelationship)
        );
    }

    // Put back, and the record taken out of the task's record set.
    fake.grant("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(
        settled(&mut adapter, &mut store, Effect::Additive, later),
        ALLOWED
    );
    fake.remove("customer:cust_42", "record", "task:t-1");
    for effect in [Effect::ReadOnly, Effect::Additive] {
        assert_eq!(
            settled(&mut adapter, &mut store, effect, later),
            denied(RelationshipDenyReason::RecordOutsideTaskScope)
        );
    }

    // And with neither.
    fake.remove("user:usr_3f9a1c2b7d4e5f60", "viewer", "customer:cust_42");
    assert_eq!(
        settled(&mut adapter, &mut store, Effect::ReadOnly, later),
        denied(RelationshipDenyReason::NoRelationshipAndOutsideTaskScope)
    );
}

#[test]
fn a_store_that_is_gone_refuses_the_call_and_a_read_is_served_for_five_seconds_at_most() {
    let world = World::new();
    let mut fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);
    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        settled(&mut adapter, &mut store, Effect::ReadOnly, T0),
        ALLOWED
    );

    fake.stop();
    std::thread::sleep(Duration::from_millis(200));
    let gone = |refused: &RelationshipOutcome| {
        assert!(
            matches!(
                outage_of(refused),
                StoreError::Unavailable | StoreError::Timeout
            ),
            "{refused:?}"
        );
    };

    // A call that changes something is refused: 503, and not a deny.
    for effect in [Effect::Additive, Effect::Destructive] {
        gone(&call(
            &mut adapter,
            &mut store,
            effect,
            T0.plus(Duration::from_secs(1)),
        ));
    }
    // A read is answered from the answer of at most five seconds ago, and
    // says that it was.
    assert_eq!(
        call(
            &mut adapter,
            &mut store,
            Effect::ReadOnly,
            T0.plus(Duration::from_secs(5))
        ),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: true,
        }
    );
    // And after that it is refused too.
    gone(&call(
        &mut adapter,
        &mut store,
        Effect::ReadOnly,
        T0.plus(Duration::from_millis(5001)),
    ));

    // An adapter that never had an answer has nothing to serve.
    let mut fresh = RelationshipAdapter::default();
    gone(&call(&mut fresh, &mut store, Effect::ReadOnly, T0));
}

#[test]
fn an_answer_that_cannot_be_used_is_not_covered_by_an_earlier_one() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    let mut store = connected(&world, &fake);
    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        settled(&mut adapter, &mut store, Effect::ReadOnly, T0),
        ALLOWED
    );
    let later = T0.plus(Duration::from_secs(1));

    // A question that ran into the store's resolution limit is refused as
    // that, for a read as much as a write.
    fake.hold(Script::ok(
        r#"{"result":{"relationship":{"error":{"input_error":"authorization_model_resolution_too_complex", "message":"x"}}, "task-scope":{"allowed":true}}}"#,
    ));
    for effect in [Effect::ReadOnly, Effect::Additive] {
        let refused = settled(&mut adapter, &mut store, effect, later);
        assert_eq!(outage_of(&refused), &StoreError::TraversalLimitExceeded);
    }
    fake.release();

    // The store answers, and what it says is not an answer: another model,
    // a question it calls invalid, a store it does not have, one question
    // answered of two. A read is not served from the cache for these,
    // because the store is not down.
    for script in [
        Script::Answer {
            status: 200,
            body: br#"{"result":{"relationship":{"allowed":true}, "task-scope":{"allowed":true}}}"#
                .to_vec(),
            models: vec![common::OTHER_MODEL],
        },
        Script::ok(
            r#"{"result":{"relationship":{"error":{"input_error":"validation_error", "message":"x"}}, "task-scope":{"allowed":true}}}"#,
        ),
        Script::status(
            400,
            r#"{"code":"authorization_model_not_found","message":"x"}"#,
        ),
        Script::ok(r#"{"result":{"relationship":{"allowed":true}}}"#),
    ] {
        fake.hold(script);
        let refused = settled(&mut adapter, &mut store, Effect::ReadOnly, later);
        fake.release();
        assert_eq!(outage_of(&refused), &StoreError::MalformedReply);
    }

    // The unusable answers invalidated the first cached decision. Obtain
    // a fresh affirmative for the independent timeout case.
    assert_eq!(adapter.cache_len(), 0);
    assert_eq!(
        settled(&mut adapter, &mut store, Effect::ReadOnly, later),
        ALLOWED
    );

    // A slow store is a timeout, which a read of the last five seconds may
    // be served through and a write may not.
    fake.hold(Script::Silence(Duration::from_millis(300)));
    assert_eq!(
        call(&mut adapter, &mut store, Effect::ReadOnly, later),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: true,
        }
    );
    let refused = call(&mut adapter, &mut store, Effect::Additive, later);
    assert_eq!(outage_of(&refused), &StoreError::Timeout);
    fake.release();
}

#[test]
fn a_partial_denial_invalidates_only_the_matching_cached_answer() {
    let world = World::new();
    let fake = FakeOpenFga::start(&world);
    fake.grant_both();
    fake.grant("customer:cust_42", "record", "task:other");
    let other = TaskId::parse("other").unwrap();
    let mut store = connected(&world, &fake);
    let read = Effect::ReadOnly;
    let later = T0.plus(Duration::from_secs(1));

    for (body, failure) in [
        (
            r#"{"result":{"relationship":{"allowed":false},"task-scope":{"error":{"internal_error":"internal_error"}}}}"#,
            StoreError::MalformedReply,
        ),
        (
            r#"{"result":{"relationship":{"error":{"internal_error":"deadline_exceeded"}},"task-scope":{"allowed":false}}}"#,
            StoreError::MalformedReply,
        ),
        (
            r#"{"result":{"relationship":{"allowed":false},"task-scope":{"error":{"input_error":"authorization_model_resolution_too_complex"}}}}"#,
            StoreError::TraversalLimitExceeded,
        ),
    ] {
        let mut adapter = RelationshipAdapter::default();
        assert_eq!(settled(&mut adapter, &mut store, read, T0), ALLOWED);
        assert_eq!(
            settled_for_task(&mut adapter, &mut store, read, T0, &other),
            ALLOWED
        );
        assert_eq!(adapter.cache_len(), 2);
        fake.hold(Script::ok(body));
        let refused = settled(&mut adapter, &mut store, read, later);
        fake.release();
        assert_eq!(outage_of(&refused), &failure, "{body}");
        assert_eq!(adapter.cache_len(), 1);

        // A later outage cannot bring back the older affirmative. The
        // independent task still has its own usable cached answer.
        fake.hold(Script::status(503, ""));
        let outage = settled(&mut adapter, &mut store, read, later);
        assert_eq!(outage_of(&outage), &StoreError::Unavailable);
        assert_eq!(
            call_for_task(&mut adapter, &mut store, read, later, &other),
            RelationshipOutcome::Allowed {
                record_in_task_scope: true,
                served_from_cache: true,
            }
        );
        fake.release();
    }
}
