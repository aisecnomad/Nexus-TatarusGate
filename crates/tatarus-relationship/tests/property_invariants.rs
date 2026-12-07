//! Property-based security invariants for `tatarus-relationship`
//! (`DEP-126`, `DEP-127`, `DEP-128`, `DEP-129`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{Effect, Namespace, Subject, UnixMillis};
use tatarus_relationship::{
    InMemoryOpenFga, MAX_CACHE_TTL, RecordRef, Relation, RelationshipAdapter, RelationshipOutcome,
    RelationshipQuery, StoreError, StoreId, TaskId,
};

const T0: UnixMillis = UnixMillis(1_800_000_000_000);

proptest! {
    #[test]
    fn deadline_is_strictly_50_ms(latency_ms in 0u64..150) {
        let mut store = InMemoryOpenFga::new();
        let tenant = Namespace::parse("finance").unwrap();
        let sid = StoreId::parse("store-1").unwrap();
        let subj = Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap();
        let rel = Relation::parse("viewer").unwrap();
        let tid = TaskId::parse("task_1").unwrap();
        let rec = RecordRef::parse("doc:d1").unwrap();
        store.grant_user(&subj, rel.clone(), rec.clone());
        store.add_task_record(tid.clone(), rec.clone());
        store.simulated_latency = Duration::from_millis(latency_ms);

        let mut adapter = RelationshipAdapter::default();
        let outcome = adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&rec),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::Additive,
            },
            &mut store,
            T0,
        );

        if latency_ms <= 50 {
            let is_allowed = matches!(outcome, RelationshipOutcome::Allowed { served_from_cache: false, .. });
            prop_assert!(is_allowed);
        } else {
            let is_outage = matches!(outcome, RelationshipOutcome::Outage(ref o) if o.http_status == 503);
            prop_assert!(is_outage);
        }
    }

    #[test]
    fn cache_fallback_is_readonly_only_and_strictly_bounded_to_5_seconds(
        configured_ttl_ms in 0u64..20_000,
        age_ms in 0u64..10_000,
        effect_idx in 0u8..3,
    ) {
        let effect = match effect_idx {
            0 => Effect::ReadOnly,
            1 => Effect::Additive,
            _ => Effect::Destructive,
        };
        let mut store = InMemoryOpenFga::new();
        let tenant = Namespace::parse("finance").unwrap();
        let sid = StoreId::parse("store-1").unwrap();
        let subj = Subject::parse("usr_7c1f3a9e5b2d4f08").unwrap();
        let rel = Relation::parse("viewer").unwrap();
        let tid = TaskId::parse("task_1").unwrap();
        let rec = RecordRef::parse("doc:d1").unwrap();
        store.grant_user(&subj, rel.clone(), rec.clone());
        store.add_task_record(tid.clone(), rec.clone());

        let mut adapter = RelationshipAdapter::new(Duration::from_millis(configured_ttl_ms), 64);
        prop_assert!(adapter.cache_ttl() <= MAX_CACHE_TTL);

        // Warm cache at T0.
        let _ = adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&rec),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: Effect::ReadOnly,
            },
            &mut store,
            T0,
        );

        // Simulate outage at T0 + age_ms.
        store.forced_error = Some(StoreError::Unavailable);
        let outcome = adapter.evaluate(
            &RelationshipQuery {
                tenant: &tenant,
                store_id: &sid,
                route_requires_check: true,
                subject: &subj,
                relation: &rel,
                record: Some(&rec),
                task_id: &tid,
                token_task_scope: None,
                tool_effect: effect,
            },
            &mut store,
            T0.plus(Duration::from_millis(age_ms)),
        );

        let effective_ttl_ms = configured_ttl_ms.min(5_000);
        let should_serve_cache = effect == Effect::ReadOnly && age_ms <= effective_ttl_ms;

        if should_serve_cache {
            let is_cached = matches!(outcome, RelationshipOutcome::Allowed { served_from_cache: true, .. });
            prop_assert!(is_cached);
        } else {
            let is_outage = matches!(outcome, RelationshipOutcome::Outage(ref o) if o.http_status == 503);
            prop_assert!(is_outage);
        }
    }

    #[test]
    fn record_ref_rejects_tuple_injection_characters(
        raw in "[\\x00-\\x7F]{0,40}",
    ) {
        let parsed = RecordRef::parse(&raw);
        let valid_chars = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s != "."
                && !s.contains("..")
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        };
        let expected_ok = match raw.split_once(':') {
            Some((t, id)) => !id.contains(':') && valid_chars(t) && valid_chars(id),
            None => false,
        };
        prop_assert_eq!(parsed.is_ok(), expected_ok);
    }
}
