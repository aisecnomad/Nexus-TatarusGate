//! Conformance and adversarial security tests for `tatarus-relationship`
//! (`ARCH-181..183`, `LIFE-051`, `POL-010`, `POL-128`, `POL-129`, `DEP-126..129`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{Effect, Reason, Subject, UnixMillis};
use tatarus_relationship::{
    InMemoryOpenFga, MAX_CACHE_TTL, MAX_TRAVERSAL_DEPTH, RecordRef, Relation, RelationshipAdapter,
    RelationshipDenyReason, RelationshipOutcome, RelationshipQuery, StoreError, TaskId, TaskScope,
    TypeError,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn user() -> Subject {
    Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap()
}

fn editor() -> Relation {
    Relation::parse("editor").unwrap()
}

fn viewer() -> Relation {
    Relation::parse("viewer").unwrap()
}

fn rec(s: &str) -> RecordRef {
    RecordRef::parse(s).unwrap()
}

fn task(s: &str) -> TaskId {
    TaskId::parse(s).unwrap()
}

#[test]
fn four_case_truth_table_requires_both_user_relationship_and_task_scope() {
    let mut store = InMemoryOpenFga::new();
    let subj = user();
    let rel = editor();
    let tid = task("task_refund_42");

    let r_both = rec("order:ord_1");
    let r_rel_only = rec("order:ord_2");
    let r_scope_only = rec("order:ord_3");
    let r_neither = rec("order:ord_4");

    store.grant_direct(subj.as_str(), rel.clone(), r_both.clone());
    store.add_task_record(tid.clone(), r_both.clone());

    store.grant_direct(subj.as_str(), rel.clone(), r_rel_only.clone());
    store.add_task_record(tid.clone(), r_scope_only.clone());

    let mut adapter = RelationshipAdapter::default();

    // Case 1: relationship AND in-set -> Allowed (`POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r_both),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: false,
        }
    );

    // Case 2: relationship AND NOT in-set -> 403 RecordOutsideTaskScope (`POL-010`, `POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r_rel_only),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::RecordOutsideTaskScope,
            record_in_task_scope: false,
        }
    );

    // Case 3: NO relationship AND in-set -> 403 NoUserRelationship (`POL-010`, `POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r_scope_only),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoUserRelationship,
            record_in_task_scope: true,
        }
    );

    // Case 4: NEITHER -> 403 NoRelationshipAndOutsideTaskScope (`POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r_neither),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
            record_in_task_scope: false,
        }
    );
}

#[test]
fn optional_route_and_recordless_call_never_query_store() {
    let mut store = InMemoryOpenFga::new();
    let subj = user();
    let rel = viewer();
    let tid = task("task_1");
    let record = rec("doc:d1");
    let mut adapter = RelationshipAdapter::default();

    // Route does not require check (`ARCH-183`) -> Skipped, zero queries.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: false,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Skipped
    );
    assert_eq!(store.query_count, 0);

    // Route requires check, but tool call names NO record (`LIFE-051`) -> Skipped, zero queries.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: None,
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Skipped
    );
    assert_eq!(store.query_count, 0);
}

#[test]
fn task_scope_only_narrows_across_hops_and_intersects_live_check() {
    let a = rec("order:A");
    let b = rec("order:B");
    let c = rec("order:C");
    let tid = task("task_tree_1");

    let parent = TaskScope::new(tid.clone(), [a.clone(), b.clone()]).unwrap();
    let hop1 = parent.narrow([a.clone()]).unwrap();
    assert!(hop1.contains(&a));
    assert!(!hop1.contains(&b));

    // Trying to add C or restore B after narrowing is refused (`POL-128`).
    assert!(matches!(
        parent.narrow([a.clone(), c.clone()]),
        Err(TypeError::ScopeWidening { .. })
    ));
    assert!(matches!(
        hop1.narrow([a.clone(), b.clone()]),
        Err(TypeError::ScopeWidening { .. })
    ));

    // Even if OpenFGA still lists B in task_tree_1, the narrowed token_task_scope (`{A}`) blocks B!
    let mut store = InMemoryOpenFga::new();
    let subj = user();
    let rel = editor();
    store.grant_direct(subj.as_str(), rel.clone(), b.clone());
    store.add_task_record(tid.clone(), b.clone());

    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&b),
                task_id: &tid,
                token_task_scope: Some(&hop1),
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::RecordOutsideTaskScope,
            record_in_task_scope: false,
        }
    );
}

#[test]
fn deadline_is_50ms_outage_returns_503_and_cache_serves_only_readonly_within_5s() {
    let mut store = InMemoryOpenFga::new();
    let subj = user();
    let rel = viewer();
    let tid = task("task_cache");
    let record = rec("customer:c_42");
    store.grant_direct(subj.as_str(), rel.clone(), record.clone());
    store.add_task_record(tid.clone(), record.clone());

    let mut adapter = RelationshipAdapter::default();

    // 45 ms succeeds (`DEP-126`) and warms cache at T0.
    store.simulated_latency = Duration::from_millis(45);
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: false,
        }
    );

    // 55 ms exceeds 50 ms deadline (`DEP-126`): write call MUST get 503 (`DEP-127`, `DEP-128`)!
    store.simulated_latency = Duration::from_millis(55);
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0.plus(Duration::from_millis(100)),
        ),
        RelationshipOutcome::Outage(ref o)
            if o.http_status == 503
                && o.retry_after_secs >= 1
                && o.reason == Reason::DependencyUnavailable
                && o.detail == StoreError::Timeout
    ));

    // Stop the store (`Unavailable`).
    store.forced_error = Some(StoreError::Unavailable);

    // Read-only call at T0 + 5,000 ms (within 5 s TTL) succeeds from cache (`DEP-128`, `DEP-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(MAX_CACHE_TTL),
        ),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: true,
        }
    );

    // Destructive write call for the EXACT SAME pair at T0 + 100 ms gets 503 — cache NEVER used (`DEP-128`).
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Destructive,
            },
            &mut store,
            T0.plus(Duration::from_millis(100)),
        ),
        RelationshipOutcome::Outage(ref o) if o.http_status == 503 && o.retry_after_secs >= 1
    ));

    // Read-only call at T0 + 5,001 ms (past 5 s TTL) gets 503 (`DEP-129`).
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(Duration::from_millis(5_001)),
        ),
        RelationshipOutcome::Outage(ref o) if o.http_status == 503 && o.retry_after_secs >= 1
    ));

    // Cache key isolates relations: `editor` is NOT served from `viewer`'s cache!
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &editor(),
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(Duration::from_millis(500)),
        ),
        RelationshipOutcome::Outage(ref o) if o.http_status == 503
    ));
}

#[test]
fn cyclic_and_overdeep_group_graphs_terminate_safely_and_injection_is_rejected() {
    // Tuple injection attempts must fail parsing.
    assert!(RecordRef::parse("doc:1#viewer@user:alice").is_err());
    assert!(RecordRef::parse("doc:1:extra").is_err());
    assert!(RecordRef::parse("doc:1\r\n").is_err());
    assert!(Relation::parse("viewer#admin").is_err());
    assert!(TaskId::parse("task 1").is_err());

    let mut store = InMemoryOpenFga::new();
    let subj = user();
    let rel = viewer();
    let tid = task("task_cyc");
    let record = rec("doc:secret");
    store.add_task_record(tid.clone(), record.clone());

    // Create a group cycle: subj -> g1 -> g2 -> g1 (no grant anywhere).
    store.add_group_member(subj.as_str(), "group:g1");
    store.add_group_member("group:g1", "group:g2");
    store.add_group_member("group:g2", "group:g1");

    let mut adapter = RelationshipAdapter::default();
    // Terminates cleanly without infinite loop and denies.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoUserRelationship,
            record_in_task_scope: true,
        }
    );

    // Over-deep chain exceeding MAX_TRAVERSAL_DEPTH fails closed as 503 TraversalLimitExceeded.
    let mut deep_store = InMemoryOpenFga::new();
    deep_store.add_task_record(tid.clone(), record.clone());
    let mut prev = subj.as_str().to_owned();
    for i in 0..=MAX_TRAVERSAL_DEPTH {
        let next = format!("group:lvl_{i}");
        deep_store.add_group_member(prev, next.clone());
        prev = next;
    }
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut deep_store,
            T0,
        ),
        RelationshipOutcome::Outage(ref o)
            if o.http_status == 503 && o.detail == StoreError::TraversalLimitExceeded
    ));
}
