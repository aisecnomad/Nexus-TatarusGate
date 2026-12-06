//! Cycle-safe, bounded in-memory OpenFGA/ReBAC tuple evaluator for local
//! conformance testing and differential harnesses.
//!
//! Supports direct `(subject, relation, record)` tuples, group-membership
//! indirection (`subject -> member -> group` + `group -> relation -> record`,
//! including nested groups), and task-scope membership (`task_id -> record`).
//! Traversal strictly enforces [`MAX_TRAVERSAL_DEPTH`] and
//! [`MAX_VISITED_NODES`] and fails closed with
//! [`StoreError::TraversalLimitExceeded`] rather than looping on cyclic graphs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use tatarus_core::Subject;

use crate::adapter::{RelationshipStorePort, StoreCheckReply, StoreError};
use crate::types::{RecordRef, Relation, TaskId};

/// Maximum group-indirection depth allowed during ReBAC traversal.
pub const MAX_TRAVERSAL_DEPTH: usize = 16;

/// Maximum graph nodes visited during a single check before failing closed.
pub const MAX_VISITED_NODES: usize = 256;

/// In-memory OpenFGA tuple store for deterministic, cycle-safe testing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryOpenFga {
    /// Direct `(subject_or_group, relation, record)` tuples.
    direct_tuples: BTreeSet<(String, Relation, RecordRef)>,
    /// Group membership edges `member -> set of parent groups`.
    group_memberships: BTreeMap<String, BTreeSet<String>>,
    /// Task-to-record memberships `task_id -> set of allowed records`.
    task_records: BTreeMap<TaskId, BTreeSet<RecordRef>>,
    /// Simulated query latency returned in [`StoreCheckReply::elapsed`].
    pub simulated_latency: Duration,
    /// When `Some(err)`, every query returns that failure (simulates outage).
    pub forced_error: Option<StoreError>,
    /// Count of live queries received (proves skipped calls hit zero queries).
    pub query_count: usize,
}

impl InMemoryOpenFga {
    /// Creates an empty in-memory OpenFGA store with 1 ms simulated latency.
    #[must_use]
    pub fn new() -> Self {
        Self {
            direct_tuples: BTreeSet::new(),
            group_memberships: BTreeMap::new(),
            task_records: BTreeMap::new(),
            simulated_latency: Duration::from_millis(1),
            forced_error: None,
            query_count: 0,
        }
    }

    /// Grants `subject` (a user ID or group ID) `relation` on `record`.
    pub fn grant_direct(
        &mut self,
        principal: impl Into<String>,
        relation: Relation,
        record: RecordRef,
    ) {
        self.direct_tuples
            .insert((principal.into(), relation, record));
    }

    /// Adds `member` (user or subgroup) to `group`.
    pub fn add_group_member(&mut self, member: impl Into<String>, group: impl Into<String>) {
        self.group_memberships
            .entry(member.into())
            .or_default()
            .insert(group.into());
    }

    /// Adds `record` to `task_id`'s record set (`POL-129`).
    pub fn add_task_record(&mut self, task_id: TaskId, record: RecordRef) {
        self.task_records.entry(task_id).or_default().insert(record);
    }

    /// Cycle-safe BFS over group memberships bounded by [`MAX_TRAVERSAL_DEPTH`]
    /// and [`MAX_VISITED_NODES`].
    fn check_relationship_bounded(
        &self,
        subject: &str,
        relation: &Relation,
        record: &RecordRef,
    ) -> Result<bool, StoreError> {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        visited.insert(subject.to_owned());
        queue.push_back((subject.to_owned(), 0));

        while let Some((current, depth)) = queue.pop_front() {
            if self
                .direct_tuples
                .contains(&(current.clone(), relation.clone(), record.clone()))
            {
                return Ok(true);
            }

            if let Some(parents) = self.group_memberships.get(&current) {
                if depth >= MAX_TRAVERSAL_DEPTH {
                    return Err(StoreError::TraversalLimitExceeded);
                }
                for parent in parents {
                    if !visited.contains(parent) {
                        if visited.len() >= MAX_VISITED_NODES {
                            return Err(StoreError::TraversalLimitExceeded);
                        }
                        visited.insert(parent.clone());
                        queue.push_back((parent.clone(), depth.saturating_add(1)));
                    }
                }
            }
        }

        Ok(false)
    }
}

impl RelationshipStorePort for InMemoryOpenFga {
    fn check(
        &mut self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
        task_id: &TaskId,
        _deadline: Duration,
    ) -> Result<StoreCheckReply, StoreError> {
        self.query_count = self.query_count.saturating_add(1);
        if let Some(err) = self.forced_error.clone() {
            return Err(err);
        }
        let user_has_relationship =
            self.check_relationship_bounded(subject.as_str(), relation, record)?;
        let record_in_task_scope = self
            .task_records
            .get(task_id)
            .is_some_and(|set| set.contains(record));

        Ok(StoreCheckReply {
            user_has_relationship,
            record_in_task_scope,
            elapsed: self.simulated_latency,
        })
    }
}
