//! One adapter for calls that run at the same time.
//!
//! [`RelationshipAdapter::evaluate`] takes the adapter exclusively while the
//! store answers, which can take the whole 50 ms deadline. Behind one lock, a
//! gateway would then ask OpenFGA about one call at a time, and every other
//! call would wait for an answer that has nothing to do with it.
//!
//! [`SharedRelationshipAdapter`] takes its lock to make the question and again
//! to keep the answer, and never while the store is asked. Answers can then
//! arrive in another order than they were given in. The cache allows for that:
//! a refusal always counts, and a "yes" that a refusal has overtaken is not
//! kept for an outage.

use std::ops::ControlFlow;
use std::sync::Mutex;

use tatarus_core::{Clock, Reason};

use crate::adapter::{
    DEFAULT_RETRY_AFTER_SECS, RelationshipAdapter, RelationshipOutage, RelationshipOutcome,
    RelationshipQuery, RelationshipStorePort, StoreError,
};

/// A [`RelationshipAdapter`] that many threads check calls with at once.
#[derive(Debug)]
pub struct SharedRelationshipAdapter {
    adapter: Mutex<RelationshipAdapter>,
}

impl SharedRelationshipAdapter {
    /// Shares `adapter`.
    #[must_use]
    pub const fn new(adapter: RelationshipAdapter) -> Self {
        Self {
            adapter: Mutex::new(adapter),
        }
    }

    /// Checks one call as [`RelationshipAdapter::evaluate`] does, without
    /// holding up the others while `store` answers. The cache lifetime starts
    /// when the reply arrives. A fallback must still be fresh when the
    /// adapter reads it under the lock.
    ///
    /// After a panic left the cache in an unknown state, every check is an
    /// [`RelationshipOutcome::Outage`].
    pub fn evaluate(
        &self,
        query: &RelationshipQuery<'_>,
        store: &mut dyn RelationshipStorePort,
        clock: &dyn Clock,
    ) -> RelationshipOutcome {
        let question = match self.with(|adapter| adapter.open(query)) {
            Some(ControlFlow::Continue(question)) => question,
            Some(ControlFlow::Break(outcome)) => return outcome,
            None => return poisoned(),
        };
        let answer = question.ask(store);
        let answered_at = clock.now();
        self.with(|adapter| adapter.close(question, answer, answered_at, clock.now()))
            .unwrap_or_else(poisoned)
    }

    /// Runs `f` under the lock, or returns `None` when it is poisoned.
    fn with<T>(&self, f: impl FnOnce(&mut RelationshipAdapter) -> T) -> Option<T> {
        self.adapter.lock().ok().map(|mut adapter| f(&mut adapter))
    }
}

const fn poisoned() -> RelationshipOutcome {
    RelationshipOutcome::Outage(RelationshipOutage {
        http_status: 503,
        retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
        reason: Reason::DependencyUnavailable,
        detail: StoreError::Unavailable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryOpenFga, RecordRef, Relation, StoreId, TaskId};
    use tatarus_core::{Effect, ManualClock, Namespace, Subject, UnixMillis};

    #[test]
    fn a_poisoned_cache_refuses_a_call_the_store_would_allow() {
        let subject = Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap();
        let relation = Relation::parse("viewer").unwrap();
        let record = RecordRef::parse("doc:1").unwrap();
        let task = TaskId::parse("task_1").unwrap();
        let mut store = InMemoryOpenFga::new();
        store.grant_user(&subject, relation.clone(), record.clone());
        store.add_task_record(task.clone(), record.clone());
        let shared = SharedRelationshipAdapter::new(RelationshipAdapter::default());
        let mut check = || {
            shared.evaluate(
                &RelationshipQuery {
                    tenant: &Namespace::parse("finance").unwrap(),
                    store_id: &StoreId::parse("store-finance-1").unwrap(),
                    route_requires_check: true,
                    subject: &subject,
                    relation: &relation,
                    record: Some(&record),
                    task_id: &task,
                    token_task_scope: None,
                    tool_effect: Effect::ReadOnly,
                },
                &mut store,
                &ManualClock::new(UnixMillis(1_800_000_000_000)),
            )
        };
        assert!(matches!(check(), RelationshipOutcome::Allowed { .. }));

        std::thread::scope(|scope| {
            let interrupted = scope.spawn(|| shared.with(|_| panic!("a change was interrupted")));
            assert!(interrupted.join().is_err());
        });

        let RelationshipOutcome::Outage(outage) = check() else {
            panic!("a call was checked against a cache in an unknown state");
        };
        assert_eq!(outage.http_status, 503);
        assert_eq!(outage.reason, Reason::DependencyUnavailable);
        assert_eq!(store.query_count, 1, "the store was asked in vain");
    }
}
