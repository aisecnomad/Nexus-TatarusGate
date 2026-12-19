//! Conformance and adversarial security tests for `tatarus-relationship`
//! (`ARCH-181..183`, `LIFE-051`, `POL-010`, `POL-128`, `POL-129`, `DEP-126..129`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tatarus_core::{Effect, Namespace, Reason, Subject, UnixMillis};
use tatarus_relationship::{
    GroupId, InMemoryOpenFga, MAX_CACHE_TTL, MAX_TRAVERSAL_DEPTH, Principal, RecordRef, Relation,
    RelationshipAdapter, RelationshipDenyReason, RelationshipOutcome, RelationshipQuery,
    RelationshipStorePort, StoreCheckReply, StoreError, StoreId, TaskId, TaskScope, TypeError,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

fn tenant(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}

fn store_id(id: &str) -> StoreId {
    StoreId::parse(id).unwrap()
}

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

fn group(s: &str) -> GroupId {
    GroupId::parse(s).unwrap()
}

#[test]
fn four_case_truth_table_requires_both_user_relationship_and_task_scope() {
    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = editor();
    let tid = task("task_refund_42");

    let r_both = rec("order:ord_1");
    let r_rel_only = rec("order:ord_2");
    let r_scope_only = rec("order:ord_3");
    let r_neither = rec("order:ord_4");

    store.grant_user(&subj, rel.clone(), r_both.clone());
    store.add_task_record(tid.clone(), r_both.clone());

    store.grant_user(&subj, rel.clone(), r_rel_only.clone());
    store.add_task_record(tid.clone(), r_scope_only.clone());

    let mut adapter = RelationshipAdapter::default();

    // Case 1: relationship AND in-set -> Allowed (`POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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

    // Case 3: NO relationship AND in-set -> 403 NoUserRelationship (`POL-010`, `POL-129`),
    // never leaking `record_in_task_scope: true` on `Denied` (`TG-AUD-025`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
            record_in_task_scope: false,
        }
    );

    // Case 4: NEITHER -> 403 NoRelationshipAndOutsideTaskScope (`POL-129`).
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_1");
    let record = rec("doc:d1");
    let mut adapter = RelationshipAdapter::default();

    // Route does not require check (`ARCH-183`) -> Skipped { record_in_task_scope: false }, zero queries.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
        RelationshipOutcome::Skipped {
            record_in_task_scope: false,
        }
    );
    assert_eq!(store.query_count, 0);

    // Route requires check, but tool call names NO record (`LIFE-051`) -> Skipped { record_in_task_scope: false }, zero queries.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
        RelationshipOutcome::Skipped {
            record_in_task_scope: false,
        }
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
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = editor();
    store.grant_user(&subj, rel.clone(), b.clone());
    store.add_task_record(tid.clone(), b.clone());

    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_cache");
    let record = rec("customer:c_42");
    store.grant_user(&subj, rel.clone(), record.clone());
    store.add_task_record(tid.clone(), record.clone());

    let mut adapter = RelationshipAdapter::default();

    // 45 ms succeeds (`DEP-126`) and warms cache at T0.
    store.simulated_latency = Duration::from_millis(45);
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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
                tenant: &t,
                store_id: &sid,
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
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_cyc");
    let record = rec("doc:secret");
    store.add_task_record(tid.clone(), record.clone());

    // Create a group cycle: subj -> g1 -> g2 -> g1 (no grant anywhere).
    let g1 = group("group:g1");
    let g2 = group("group:g2");
    store.add_user_to_group(&subj, g1.clone());
    store.add_subgroup(g1.clone(), g2.clone());
    store.add_subgroup(g2, g1);

    let mut adapter = RelationshipAdapter::default();
    // Terminates cleanly without infinite loop and denies with `record_in_task_scope: false`.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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
            record_in_task_scope: false,
        }
    );

    // Over-deep chain exceeding MAX_TRAVERSAL_DEPTH fails closed as 503 TraversalLimitExceeded.
    let mut deep_store = InMemoryOpenFga::new();
    deep_store.add_task_record(tid.clone(), record.clone());
    let first_group = group("group:lvl_0");
    deep_store.add_user_to_group(&subj, first_group.clone());
    let mut prev = first_group;
    for i in 1..=MAX_TRAVERSAL_DEPTH {
        let next = group(&format!("group:lvl_{i}"));
        deep_store.add_subgroup(prev, next.clone());
        prev = next;
    }
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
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

#[test]
fn cross_task_scope_zero_ttl_non_outage_fallback_and_deserialized_scope_limit_fail_closed() {
    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid_a = task("task_alpha");
    let tid_b = task("task_beta");
    let record = rec("doc:sensitive_1");
    store.grant_user(&subj, rel.clone(), record.clone());
    store.add_task_record(tid_a.clone(), record.clone());
    store.add_task_record(tid_b.clone(), record.clone());

    // Cross-task token_task_scope from task_alpha must NEVER authorize task_beta.
    let scope_alpha = TaskScope::new(tid_a.clone(), [record.clone()]).unwrap();
    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid_b,
                token_task_scope: Some(&scope_alpha),
                tool_effect: Effect::ReadOnly,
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

    // Warm cache for task_alpha, then verify TraversalLimitExceeded / MalformedReply
    // NEVER fall back to ReadOnly outage cache.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid_a,
                token_task_scope: Some(&scope_alpha),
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
    for detail in [
        StoreError::TraversalLimitExceeded,
        StoreError::MalformedReply,
    ] {
        store.forced_error = Some(detail.clone());
        assert!(matches!(
            adapter.evaluate(
                &RelationshipQuery {
                    tenant: &t,
                    store_id: &sid,
                    route_requires_check: true,
                    subject: &subj,
                    relation: &rel,
                    record: Some(&record),
                    task_id: &tid_a,
                    token_task_scope: Some(&scope_alpha),
                    tool_effect: Effect::ReadOnly,
                },
                &mut store,
                T0.plus(Duration::from_millis(100)),
            ),
            RelationshipOutcome::Outage(ref o) if o.http_status == 503 && o.detail == detail
        ));
    }

    // Zero cache_ttl disables cache fallback even at age == 0.
    store.forced_error = None;
    let mut zero_ttl = RelationshipAdapter::new(Duration::ZERO, 128);
    assert!(matches!(
        zero_ttl.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid_a,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Allowed { .. }
    ));
    store.forced_error = Some(StoreError::Unavailable);
    assert!(matches!(
        zero_ttl.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&record),
                task_id: &tid_a,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        ),
        RelationshipOutcome::Outage(ref o) if o.http_status == 503
    ));

    // Deserializing > MAX_TASK_RECORDS fails closed via `TaskScope`'s serde `try_from`.
    struct TooManyScopeDe;
    impl<'de> serde::Deserializer<'de> for TooManyScopeDe {
        type Error = serde::de::value::Error;
        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            visitor.visit_map(ScopeMap { idx: 0 })
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }
    }
    struct ScopeMap {
        idx: usize,
    }
    impl<'de> serde::de::MapAccess<'de> for ScopeMap {
        type Error = serde::de::value::Error;
        fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: K,
        ) -> Result<Option<K::Value>, Self::Error> {
            use serde::de::IntoDeserializer;
            let key = match self.idx {
                0 => "task_id",
                1 => "records",
                _ => return Ok(None),
            };
            self.idx = self.idx.saturating_add(1);
            seed.deserialize(key.into_deserializer()).map(Some)
        }
        fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
            &mut self,
            seed: V,
        ) -> Result<V::Value, Self::Error> {
            use serde::de::IntoDeserializer;
            if self.idx == 1 {
                seed.deserialize("task_alpha".into_deserializer())
            } else {
                let items = (0..=tatarus_relationship::MAX_TASK_RECORDS)
                    .map(|i| format!("doc:r_{i}"))
                    .chain(std::iter::once("invalid-record-after-the-limit".to_owned()));
                seed.deserialize(serde::de::value::SeqDeserializer::new(items))
            }
        }
    }
    let error = <TaskScope as serde::Deserialize>::deserialize(TooManyScopeDe).unwrap_err();
    assert_eq!(
        error.to_string(),
        tatarus_relationship::TypeError::TooManyRecords.to_string()
    );
}

#[test]
fn cache_key_isolates_tenants_and_store_ids_and_bound_scope_blocks_cross_tenant() {
    let mut store = InMemoryOpenFga::new();
    let svc = Subject::parse("spiffe://prod.example/ns/shared/sa/worker").unwrap();
    let rel = viewer();
    let tid = task("task_shared");
    let record = rec("doc:1");
    store.grant_user(&svc, rel.clone(), record.clone());
    store.add_task_record(tid.clone(), record.clone());

    let tenant_a = tenant("alpha");
    let tenant_b = tenant("beta");
    let store_1 = store_id("store-1");
    let store_2 = store_id("store-2");

    let mut adapter = RelationshipAdapter::default();
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant_a,
                store_id: &store_1,
                route_requires_check: true,
                subject: &svc,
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

    // Outage: tenant `beta` on same `store_1` MUST NOT receive tenant `alpha`'s cached entry!
    store.forced_error = Some(StoreError::Unavailable);
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant_b,
                store_id: &store_1,
                route_requires_check: true,
                subject: &svc,
                relation: &rel,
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

    // Outage: same tenant `alpha` on different `store_2` MUST NOT receive `store_1`'s cached entry!
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant_a,
                store_id: &store_2,
                route_requires_check: true,
                subject: &svc,
                relation: &rel,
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

    // Bound adapter refuses cross-tenant or cross-store queries fail-closed with zero store calls.
    store.forced_error = None;
    let before_queries = store.query_count;
    let mut bound = RelationshipAdapter::default().bind_scope(tenant_a, store_1);
    assert_eq!(
        bound.evaluate(
            &RelationshipQuery {
                tenant: &tenant_b,
                store_id: &store_2,
                route_requires_check: true,
                subject: &svc,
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
            detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
            record_in_task_scope: false,
        }
    );
    assert_eq!(store.query_count, before_queries);
}

#[test]
fn skipped_decisions_bind_token_task_scope_and_keep_record_in_task_scope_false() {
    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_alpha");
    let other_tid = task("task_beta");
    let rec_a = rec("doc:a");
    let rec_b = rec("doc:b");
    let scope_a = TaskScope::new(tid.clone(), [rec_a.clone()]).unwrap();
    let mut adapter = RelationshipAdapter::default();

    // 1. Mismatched `token_task_scope` on a recordless checked route MUST deny (`RecordOutsideTaskScope`),
    //    never silently `Skipped` (`NTG-SWARM-027`).
    let outcome = adapter.evaluate(
        &RelationshipQuery {
            tenant: &t,
            store_id: &sid,
            route_requires_check: true,
            subject: &subj,
            relation: &rel,
            record: None,
            task_id: &other_tid,
            token_task_scope: Some(&scope_a),
            tool_effect: Effect::ReadOnly,
        },
        &mut store,
        T0,
    );
    assert_eq!(
        outcome,
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::RecordOutsideTaskScope,
            record_in_task_scope: false,
        }
    );
    assert!(!outcome.record_in_task_scope());

    // 2. Out-of-scope record on `!route_requires_check` route MUST deny with zero store queries.
    let outcome2 = adapter.evaluate(
        &RelationshipQuery {
            tenant: &t,
            store_id: &sid,
            route_requires_check: false,
            subject: &subj,
            relation: &rel,
            record: Some(&rec_b),
            task_id: &tid,
            token_task_scope: Some(&scope_a),
            tool_effect: Effect::ReadOnly,
        },
        &mut store,
        T0,
    );
    assert_eq!(
        outcome2,
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::RecordOutsideTaskScope,
            record_in_task_scope: false,
        }
    );

    // 3. Matching `token_task_scope` on a recordless call returns `Skipped { record_in_task_scope: false }`.
    let skipped = adapter.evaluate(
        &RelationshipQuery {
            tenant: &t,
            store_id: &sid,
            route_requires_check: true,
            subject: &subj,
            relation: &rel,
            record: None,
            task_id: &tid,
            token_task_scope: Some(&scope_a),
            tool_effect: Effect::ReadOnly,
        },
        &mut store,
        T0,
    );
    assert_eq!(
        skipped,
        RelationshipOutcome::Skipped {
            record_in_task_scope: false,
        }
    );
    assert!(!skipped.record_in_task_scope());
    assert_eq!(store.query_count, 0);
}

#[test]
fn identifiers_reject_dot_and_dotdot_path_segments() {
    for bad_rec in ["doc:.", "doc:..", ".:1", "..:1", "doc:a..b", "doc:..x"] {
        assert!(
            matches!(
                RecordRef::parse(bad_rec),
                Err(TypeError::InvalidCharacters { .. })
            ),
            "expected InvalidCharacters for {bad_rec}"
        );
    }
    for bad_seg in [".", "..", "a..b", "..x", "x.."] {
        assert!(Relation::parse(bad_seg).is_err(), "relation {bad_seg}");
        assert!(TaskId::parse(bad_seg).is_err(), "task {bad_seg}");
        assert!(StoreId::parse(bad_seg).is_err(), "store {bad_seg}");
        assert!(GroupId::parse(bad_seg).is_err(), "group {bad_seg}");
    }
    assert!(GroupId::parse("group:..").is_err());
    assert!(GroupId::parse("group:.").is_err());

    // Valid single-dot filenames/versions still parse cleanly.
    assert!(RecordRef::parse("doc:report_v1.2.pdf").is_ok());
    assert!(StoreId::parse("store.v1").is_ok());
}

#[test]
fn fifo_cache_eviction_is_bounded_and_evicts_oldest_inserted() {
    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_fifo");
    let r1 = rec("doc:1");
    let r2 = rec("doc:2");
    let r3 = rec("doc:3");

    for r in [&r1, &r2, &r3] {
        store.grant_user(&subj, rel.clone(), r.clone());
        store.add_task_record(tid.clone(), r.clone());
    }

    let mut adapter = RelationshipAdapter::new(MAX_CACHE_TTL, 2);
    for (idx, r) in [&r1, &r2].into_iter().enumerate() {
        let now = T0.plus(Duration::from_millis(u64::try_from(idx).unwrap()));
        assert!(matches!(
            adapter.evaluate(
                &RelationshipQuery {
                    tenant: &t,
                    store_id: &sid,
                    route_requires_check: true,
                    subject: &subj,
                    relation: &rel,
                    record: Some(r),
                    task_id: &tid,
                    token_task_scope: None,
                    tool_effect: Effect::ReadOnly,
                },
                &mut store,
                now,
            ),
            RelationshipOutcome::Allowed { .. }
        ));
    }
    assert_eq!(adapter.cache_len(), 2);

    // Refreshing `r1` updates its value in place without evicting `r2` or growing cache.
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r1),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(Duration::from_millis(10)),
        ),
        RelationshipOutcome::Allowed { .. }
    ));
    assert_eq!(adapter.cache_len(), 2);

    // Inserting `r3` evicts `r1` (first-in, first-out) in O(1) while retaining `r2` and `r3`.
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r3),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(Duration::from_millis(20)),
        ),
        RelationshipOutcome::Allowed { .. }
    ));
    assert_eq!(adapter.cache_len(), 2);

    store.forced_error = Some(StoreError::Unavailable);
    // `r1` was FIFO-evicted -> 503 Outage; `r2` and `r3` are still cached.
    assert!(matches!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&r1),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0.plus(Duration::from_millis(30)),
        ),
        RelationshipOutcome::Outage(_)
    ));
    for r in [&r2, &r3] {
        assert_eq!(
            adapter.evaluate(
                &RelationshipQuery {
                    tenant: &t,
                    store_id: &sid,
                    route_requires_check: true,
                    subject: &subj,
                    relation: &rel,
                    record: Some(r),
                    task_id: &tid,
                    token_task_scope: None,
                    tool_effect: Effect::ReadOnly,
                },
                &mut store,
                T0.plus(Duration::from_millis(30)),
            ),
            RelationshipOutcome::Allowed {
                record_in_task_scope: true,
                served_from_cache: true,
            }
        );
    }
}

#[test]
fn evaluator_separates_user_and_group_namespaces_and_enforces_wall_clock_deadline() {
    let victim = Subject::parse("usr_1111111111111111").unwrap();
    let attacker = Subject::parse("usr_2222222222222222").unwrap();
    let svc = Subject::parse("spiffe://prod.example/ns/a/sa/b").unwrap();

    // `GroupId` rejects user and service subject formats (`TG-AUD-096`).
    assert!(GroupId::parse(victim.as_str()).is_err());
    assert!(GroupId::parse(svc.as_str()).is_err());
    assert!(GroupId::parse("user:alice").is_err());

    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let rel = viewer();
    let tid = task("task_ns");
    let secret = rec("doc:secret");
    let admins = group("group:admins");
    let leads = group("group:leads");

    store.grant_principal(Principal::User(victim.clone()), rel.clone(), secret.clone());
    store.grant_principal(
        Principal::Group(admins.clone()),
        rel.clone(),
        secret.clone(),
    );
    store.add_subgroup(leads.clone(), admins);
    store.add_user_to_group(&attacker, leads);
    store.add_task_record(tid.clone(), secret.clone());

    let mut adapter = RelationshipAdapter::default();
    // Attacker gets access ONLY through legitimate `leads -> admins` membership;
    // victim's direct permissions stay strictly isolated from attacker when not in `admins`.
    assert_eq!(
        adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &attacker,
                relation: &rel,
                record: Some(&secret),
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

    // Wall-clock slow store that lies about `elapsed = 1ms` still times out (`TG-AUD-096`).
    struct DishonestSlowStore;
    impl RelationshipStorePort for DishonestSlowStore {
        fn check(
            &mut self,
            _subject: &Subject,
            _relation: &Relation,
            _record: &RecordRef,
            _task_id: &TaskId,
            _deadline: Duration,
        ) -> Result<StoreCheckReply, StoreError> {
            std::thread::sleep(Duration::from_millis(60));
            Ok(StoreCheckReply {
                user_has_relationship: true,
                record_in_task_scope: true,
                elapsed: Duration::from_millis(1),
            })
        }
    }

    let mut slow = DishonestSlowStore;
    let mut fresh_adapter = RelationshipAdapter::default();
    assert!(matches!(
        fresh_adapter.evaluate(
            &RelationshipQuery {
                tenant: &t,
                store_id: &sid,
                route_requires_check: true,
                subject: &victim,
                relation: &rel,
                record: Some(&secret),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut slow,
            T0,
        ),
        RelationshipOutcome::Outage(ref o)
            if o.http_status == 503 && o.detail == StoreError::Timeout
    ));
}

#[test]
fn late_authoritative_deny_evicts_cached_allow_and_denies_immediately() {
    let mut store = InMemoryOpenFga::new();
    let t = tenant("finance");
    let sid = store_id("store-finance-1");
    let subj = user();
    let rel = viewer();
    let tid = task("task_late_deny");
    let r = rec("doc:revoked");

    store.grant_user(&subj, rel.clone(), r.clone());
    store.add_task_record(tid.clone(), r.clone());

    let mut adapter = RelationshipAdapter::default();
    let query = RelationshipQuery {
        tenant: &t,
        store_id: &sid,
        route_requires_check: true,
        subject: &subj,
        relation: &rel,
        record: Some(&r),
        task_id: &tid,
        token_task_scope: None,
        tool_effect: Effect::ReadOnly,
    };

    // t0: fast positive answer populates cache.
    assert_eq!(
        adapter.evaluate(&query, &mut store, T0),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: false,
        }
    );
    assert_eq!(adapter.cache_len(), 1);

    // t0 + 1s: relationship is revoked AND the store answers slowly (60 ms > 50 ms).
    // `CC-SWARM-021`: The authoritative negative answer must evict the cached allow
    // and return `Denied` immediately rather than serving the stale cached allow.
    let mut revoked_store = InMemoryOpenFga::new();
    revoked_store.add_task_record(tid.clone(), r.clone());
    revoked_store.simulated_latency = Duration::from_millis(60);
    assert_eq!(
        adapter.evaluate(&query, &mut revoked_store, T0.plus(Duration::from_secs(1))),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: tatarus_core::Reason::PolicyDenied,
            detail: tatarus_relationship::RelationshipDenyReason::NoUserRelationship,
            record_in_task_scope: false,
        }
    );
    assert_eq!(adapter.cache_len(), 0);
}

/// A bound adapter used to trust whatever port it was handed, as long as the
/// query named the bound store. A port that attests a different store must
/// be refused before it is asked, and a matching attestation must still be
/// asked (`RS5`).
#[test]
fn a_port_that_attests_another_store_is_refused_before_it_is_asked() {
    struct AttestingStore {
        attested: StoreId,
        calls: usize,
    }

    impl RelationshipStorePort for AttestingStore {
        fn attested_store_id(&self) -> Option<&StoreId> {
            Some(&self.attested)
        }

        fn check(
            &mut self,
            _subject: &Subject,
            _relation: &Relation,
            _record: &RecordRef,
            _task_id: &TaskId,
            _deadline: Duration,
        ) -> Result<StoreCheckReply, StoreError> {
            self.calls += 1;
            Ok(StoreCheckReply {
                user_has_relationship: true,
                record_in_task_scope: true,
                elapsed: Duration::from_millis(1),
            })
        }
    }

    let t = tenant("finance");
    let ours = store_id("store-finance-1");
    let theirs = store_id("store-other-9");
    let subj = user();
    let rel = viewer();
    let tid = task("task_rs5");
    let r = rec("doc:ledger");
    let query = RelationshipQuery {
        tenant: &t,
        store_id: &ours,
        route_requires_check: true,
        subject: &subj,
        relation: &rel,
        record: Some(&r),
        task_id: &tid,
        token_task_scope: None,
        tool_effect: Effect::ReadOnly,
    };

    let mut adapter = RelationshipAdapter::default().bind_scope(t.clone(), ours.clone());
    let mut foreign = AttestingStore {
        attested: theirs,
        calls: 0,
    };
    assert_eq!(
        adapter.evaluate(&query, &mut foreign, T0),
        RelationshipOutcome::Denied {
            http_status: 403,
            reason: Reason::PolicyDenied,
            detail: RelationshipDenyReason::NoRelationshipAndOutsideTaskScope,
            record_in_task_scope: false,
        }
    );
    assert_eq!(foreign.calls, 0);
    assert_eq!(adapter.cache_len(), 0);

    let mut matching = AttestingStore {
        attested: ours.clone(),
        calls: 0,
    };
    assert_eq!(
        adapter.evaluate(&query, &mut matching, T0),
        RelationshipOutcome::Allowed {
            record_in_task_scope: true,
            served_from_cache: false,
        }
    );
    assert_eq!(matching.calls, 1);
}
