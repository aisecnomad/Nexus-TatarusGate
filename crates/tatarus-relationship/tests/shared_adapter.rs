//! One adapter behind many calls. They wait for the store side by side, and
//! whatever order the answers arrive in, an outage never brings back a
//! relationship that the store has refused (`CC-SWARM-021`, `DEP-128`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use tatarus_core::{Clock, Effect, ManualClock, Namespace, Subject, UnixMillis};
use tatarus_relationship::{
    MAX_CACHE_TTL, RELATIONSHIP_DEADLINE, RecordRef, Relation, RelationshipAdapter,
    RelationshipOutcome, RelationshipQuery, RelationshipStorePort, SharedRelationshipAdapter,
    StoreCheckReply, StoreError, StoreId, TaskId,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
/// Longer than any scheduler needs. Only a failing test waits this long.
const PATIENCE: Duration = Duration::from_secs(5);

const YES: Result<StoreCheckReply, StoreError> = answer(true, Duration::ZERO);
const NO: Result<StoreCheckReply, StoreError> = answer(false, Duration::ZERO);
const LATE_NO: Result<StoreCheckReply, StoreError> = answer(false, Duration::from_millis(60));
const UNUSABLE: Result<StoreCheckReply, StoreError> = Err(StoreError::MalformedReply);
const DOWN: Result<StoreCheckReply, StoreError> = Err(StoreError::Unavailable);

const fn answer(
    user_has_relationship: bool,
    elapsed: Duration,
) -> Result<StoreCheckReply, StoreError> {
    Ok(StoreCheckReply {
        user_has_relationship,
        record_in_task_scope: true,
        elapsed,
    })
}

/// A store that gives this answer to every question.
struct Always(Result<StoreCheckReply, StoreError>);

impl RelationshipStorePort for Always {
    fn check(
        &mut self,
        _: &Subject,
        _: &Relation,
        _: &RecordRef,
        _: &TaskId,
        _: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        self.0.clone()
    }
}

/// A store that gives its answer after `event` has happened on another
/// thread. It is down when the adapter is not free for that to happen.
struct Meanwhile<F> {
    event: Option<F>,
    answer: Result<StoreCheckReply, StoreError>,
}

impl<F: FnOnce() + Send + 'static> RelationshipStorePort for Meanwhile<F> {
    fn check(
        &mut self,
        _: &Subject,
        _: &Relation,
        _: &RecordRef,
        _: &TaskId,
        _: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        let event = self.event.take().expect("the store is asked once");
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            event();
            done.send(()).unwrap();
        });
        match finished.recv_timeout(PATIENCE) {
            Ok(()) => self.answer.clone(),
            Err(_) => Err(StoreError::Unavailable),
        }
    }
}

/// Checks a read of `record` for one user in one task.
fn check(
    adapter: &SharedRelationshipAdapter,
    record: &str,
    store: &mut dyn RelationshipStorePort,
) -> RelationshipOutcome {
    check_with_clock(adapter, record, store, &ManualClock::new(T0))
}

fn check_with_clock(
    adapter: &SharedRelationshipAdapter,
    record: &str,
    store: &mut dyn RelationshipStorePort,
    clock: &dyn Clock,
) -> RelationshipOutcome {
    adapter.evaluate(
        &RelationshipQuery {
            tenant: &Namespace::parse("finance").unwrap(),
            store_id: &StoreId::parse("store-finance-1").unwrap(),
            route_requires_check: true,
            subject: &Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap(),
            relation: &Relation::parse("viewer").unwrap(),
            record: Some(&RecordRef::parse(record).unwrap()),
            task_id: &TaskId::parse("task_1").unwrap(),
            token_task_scope: None,
            tool_effect: Effect::ReadOnly,
        },
        store,
        clock,
    )
}

fn allowed_in_an_outage(adapter: &SharedRelationshipAdapter, record: &str) -> bool {
    matches!(
        check(adapter, record, &mut Always(DOWN)),
        RelationshipOutcome::Allowed { .. }
    )
}

fn shared(max_entries: usize) -> Arc<SharedRelationshipAdapter> {
    Arc::new(SharedRelationshipAdapter::new(RelationshipAdapter::new(
        MAX_CACHE_TTL,
        max_entries,
    )))
}

#[test]
fn outage_fallback_must_still_be_fresh_after_the_store_wait() {
    let adapter = shared(1);
    let clock = Arc::new(ManualClock::new(T0));
    let read = |store: &mut dyn RelationshipStorePort| {
        check_with_clock(&adapter, "doc:1", store, clock.as_ref())
    };
    assert!(matches!(
        read(&mut Always(YES)),
        RelationshipOutcome::Allowed {
            served_from_cache: false,
            ..
        }
    ));

    // A read at exactly five seconds can still use the cached answer.
    clock.advance(MAX_CACHE_TTL);
    assert!(matches!(
        read(&mut Always(DOWN)),
        RelationshipOutcome::Allowed {
            served_from_cache: true,
            ..
        }
    ));

    // The next read starts at the same instant, but the entry expires
    // while the store is unavailable. No real-time sleep is needed.
    let waiting = Arc::clone(&clock);
    let outcome = read(&mut Meanwhile {
        event: Some(move || waiting.advance(Duration::from_millis(1))),
        answer: DOWN,
    });
    assert!(matches!(outcome, RelationshipOutcome::Outage(_)));
}

#[test]
fn questions_wait_for_the_store_side_by_side() {
    const CALLS: usize = 8;
    /// Holds each question until all of them have reached the store, and
    /// notes whether they did.
    struct Meeting<'a> {
        present: &'a Mutex<usize>,
        arrived: &'a Condvar,
        complete: bool,
    }
    impl RelationshipStorePort for Meeting<'_> {
        fn check(
            &mut self,
            _: &Subject,
            _: &Relation,
            _: &RecordRef,
            _: &TaskId,
            _: Duration,
        ) -> Result<StoreCheckReply, StoreError> {
            let mut present = self.present.lock().unwrap();
            *present = present.saturating_add(1);
            self.arrived.notify_all();
            let (_present, wait) = self
                .arrived
                .wait_timeout_while(present, PATIENCE, |present| *present < CALLS)
                .unwrap();
            self.complete = !wait.timed_out();
            YES
        }
    }
    let adapter = shared(16);
    let (present, arrived) = (Mutex::new(0), Condvar::new());

    let met: Vec<bool> = std::thread::scope(|scope| {
        let calls: Vec<_> = (0..CALLS)
            .map(|n| {
                let (adapter, present, arrived) = (&adapter, &present, &arrived);
                scope.spawn(move || {
                    let mut store = Meeting {
                        present,
                        arrived,
                        complete: false,
                    };
                    // The outcome depends on the 50 ms deadline, and so on how
                    // busy the machine is. That the questions met does not.
                    let _outcome = check(adapter, &format!("doc:{n}"), &mut store);
                    store.complete
                })
            })
            .collect();
        calls.into_iter().map(|c| c.join().unwrap()).collect()
    });

    assert_eq!(met, [true; CALLS]);
}

/// While a question is out, another one for the same record is refused, in
/// each way a refusal can arrive. Then the first comes back with "yes". It is
/// a live answer to its own call, and must not be kept.
#[test]
fn a_yes_that_a_refusal_has_overtaken_is_not_kept_for_an_outage() {
    type Event = fn(&SharedRelationshipAdapter);
    const DOC: &str = "doc:1";
    let refusals: [(&str, Event); 4] = [
        ("refused in time", |adapter| {
            check(adapter, DOC, &mut Always(NO));
        }),
        ("refused after the deadline", |adapter| {
            check(adapter, DOC, &mut Always(LATE_NO));
        }),
        ("an answer that cannot be used", |adapter| {
            check(adapter, DOC, &mut Always(UNUSABLE));
        }),
        ("refused, and evicted since", |adapter| {
            check(adapter, DOC, &mut Always(NO));
            check(adapter, "doc:2", &mut Always(YES));
        }),
    ];
    for (what, refusal) in refusals {
        // One entry: the second record of the last case evicts the first.
        let adapter = shared(1);
        let rival = Arc::clone(&adapter);
        let outcome = check(
            &adapter,
            DOC,
            &mut Meanwhile {
                event: Some(move || refusal(&rival)),
                answer: YES,
            },
        );
        assert!(
            matches!(
                outcome,
                RelationshipOutcome::Allowed { .. } | RelationshipOutcome::Outage(_)
            ),
            "{what}: {outcome:?}"
        );
        assert!(!allowed_in_an_outage(&adapter, DOC), "{what}");
    }

    // The same, with nothing refused: then an outage is served.
    let adapter = shared(1);
    let rival = Arc::clone(&adapter);
    check(
        &adapter,
        DOC,
        &mut Meanwhile {
            event: Some(move || {
                check(&rival, DOC, &mut Always(YES));
            }),
            answer: YES,
        },
    );
    assert!(allowed_in_an_outage(&adapter, DOC));
}

/// The refusal was asked for first, and a "yes" was given and kept while it
/// was out. Which of the two the store gave last is not known.
#[test]
fn a_refusal_counts_even_when_a_yes_was_asked_for_after_it() {
    for refusal in [NO, LATE_NO, UNUSABLE] {
        let adapter = shared(16);
        let rival = Arc::clone(&adapter);
        check(
            &adapter,
            "doc:1",
            &mut Meanwhile {
                event: Some(move || {
                    check(&rival, "doc:1", &mut Always(YES));
                    assert!(allowed_in_an_outage(&rival, "doc:1"));
                }),
                answer: refusal.clone(),
            },
        );
        assert!(!allowed_in_an_outage(&adapter, "doc:1"), "{refusal:?}");
    }
}

/// A relationship that is granted again is kept again.
#[test]
fn a_yes_asked_for_after_the_refusal_is_kept() {
    for refusal in [NO, LATE_NO, UNUSABLE] {
        let adapter = shared(16);
        check(&adapter, "doc:1", &mut Always(refusal.clone()));
        assert!(!allowed_in_an_outage(&adapter, "doc:1"), "{refusal:?}");
        check(&adapter, "doc:1", &mut Always(YES));
        assert!(allowed_in_an_outage(&adapter, "doc:1"), "{refusal:?}");
    }
}

#[test]
fn a_store_that_panics_takes_down_only_its_own_check() {
    struct Broken;
    impl RelationshipStorePort for Broken {
        fn check(
            &mut self,
            _: &Subject,
            _: &Relation,
            _: &RecordRef,
            _: &TaskId,
            _: Duration,
        ) -> Result<StoreCheckReply, StoreError> {
            panic!("a broken store");
        }
    }
    let adapter = shared(16);
    let panicked = std::thread::scope(|scope| {
        scope
            .spawn(|| check(&adapter, "doc:1", &mut Broken))
            .join()
            .is_err()
    });
    assert!(panicked);
    assert_eq!(
        check(&adapter, "doc:1", &mut Always(YES)),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: false,
        }
    );
}

/// The late answer above is late by the store's own account.
#[test]
fn the_late_refusal_of_these_tests_is_past_the_deadline() {
    assert!(LATE_NO.unwrap().elapsed > RELATIONSHIP_DEADLINE);
}
