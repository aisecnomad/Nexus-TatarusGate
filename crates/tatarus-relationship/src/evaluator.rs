//! Cycle-safe, bounded in-memory OpenFGA/ReBAC tuple evaluator for local
//! conformance testing and differential harnesses.
//!
//! Supports direct `(user, relation, record)` and `(group, relation, record)`
//! tuples, strictly separated user and group principal namespaces
//! (`TG-AUD-096`), group-membership indirection (`user -> member -> group` and
//! `subgroup -> parent group`), and task-scope membership (`task_id -> record`).
//! Traversal strictly enforces [`MAX_TRAVERSAL_DEPTH`] and
//! [`MAX_VISITED_NODES`] and fails closed with
//! [`StoreError::TraversalLimitExceeded`] rather than looping on cyclic graphs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use tatarus_core::Subject;

use crate::adapter::{RelationshipStorePort, StoreCheckReply, StoreError};
use crate::types::{GroupId, RecordRef, Relation, TaskId};

/// Maximum group-indirection depth allowed during ReBAC traversal.
pub const MAX_TRAVERSAL_DEPTH: usize = 16;

/// Maximum graph nodes visited during a single check before failing closed.
pub const MAX_VISITED_NODES: usize = 256;

/// Strongly typed principal for direct tuple grants, separating users/services
/// from groups so their identifier namespaces can never collide (`TG-AUD-096`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// Authenticated user or SPIFFE service workload subject.
    User(Subject),
    /// Named group in the disjoint group namespace.
    Group(GroupId),
}

/// In-memory OpenFGA tuple store for deterministic, cycle-safe testing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryOpenFga {
    /// Direct `(subject, relation, record)` tuples in the user/service namespace.
    user_direct_tuples: BTreeSet<(Subject, Relation, RecordRef)>,
    /// Direct `(group, relation, record)` tuples in the group namespace.
    group_direct_tuples: BTreeSet<(GroupId, Relation, RecordRef)>,
    /// User-to-group memberships `subject -> set of parent groups`.
    user_groups: BTreeMap<Subject, BTreeSet<GroupId>>,
    /// Nested group memberships `subgroup -> set of parent groups`.
    group_parents: BTreeMap<GroupId, BTreeSet<GroupId>>,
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
            user_direct_tuples: BTreeSet::new(),
            group_direct_tuples: BTreeSet::new(),
            user_groups: BTreeMap::new(),
            group_parents: BTreeMap::new(),
            task_records: BTreeMap::new(),
            simulated_latency: Duration::from_millis(1),
            forced_error: None,
            query_count: 0,
        }
    }

    /// Grants `principal` (`User` or `Group`) `relation` on `record`.
    pub fn grant_principal(&mut self, principal: Principal, relation: Relation, record: RecordRef) {
        match principal {
            Principal::User(user) => self.grant_user(&user, relation, record),
            Principal::Group(group) => self.grant_group(group, relation, record),
        }
    }

    /// Grants a user or service [`Subject`] direct `relation` on `record`.
    pub fn grant_user(&mut self, user: &Subject, relation: Relation, record: RecordRef) {
        self.user_direct_tuples
            .insert((user.clone(), relation, record));
    }

    /// Grants a [`GroupId`] direct `relation` on `record`.
    pub fn grant_group(&mut self, group: GroupId, relation: Relation, record: RecordRef) {
        self.group_direct_tuples.insert((group, relation, record));
    }

    /// Adds a user or service [`Subject`] as a member of `group`.
    pub fn add_user_to_group(&mut self, user: &Subject, group: GroupId) {
        self.user_groups
            .entry(user.clone())
            .or_default()
            .insert(group);
    }

    /// Adds a subgroup `member` as a member of parent `group`.
    pub fn add_subgroup(&mut self, member: GroupId, group: GroupId) {
        self.group_parents.entry(member).or_default().insert(group);
    }

    /// Adds `record` to `task_id`'s record set (`POL-129`).
    pub fn add_task_record(&mut self, task_id: TaskId, record: RecordRef) {
        self.task_records.entry(task_id).or_default().insert(record);
    }

    /// Cycle-safe BFS over disjoint user-to-group and group-to-group memberships
    /// bounded by [`MAX_TRAVERSAL_DEPTH`] and [`MAX_VISITED_NODES`].
    fn check_relationship_bounded(
        &self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
    ) -> Result<bool, StoreError> {
        if self
            .user_direct_tuples
            .contains(&(subject.clone(), relation.clone(), record.clone()))
        {
            return Ok(true);
        }

        let mut visited_groups: BTreeSet<GroupId> = BTreeSet::new();
        let mut queue: VecDeque<(GroupId, usize)> = VecDeque::new();

        if let Some(direct_groups) = self.user_groups.get(subject) {
            if MAX_TRAVERSAL_DEPTH == 0 && !direct_groups.is_empty() {
                return Err(StoreError::TraversalLimitExceeded);
            }
            for group in direct_groups {
                if !visited_groups.contains(group) {
                    if 1usize.saturating_add(visited_groups.len()) >= MAX_VISITED_NODES {
                        return Err(StoreError::TraversalLimitExceeded);
                    }
                    visited_groups.insert(group.clone());
                    queue.push_back((group.clone(), 1));
                }
            }
        }

        while let Some((current_group, depth)) = queue.pop_front() {
            if self.group_direct_tuples.contains(&(
                current_group.clone(),
                relation.clone(),
                record.clone(),
            )) {
                return Ok(true);
            }

            if let Some(parents) = self.group_parents.get(&current_group)
                && !parents.is_empty()
            {
                if depth >= MAX_TRAVERSAL_DEPTH {
                    return Err(StoreError::TraversalLimitExceeded);
                }
                for parent in parents {
                    if !visited_groups.contains(parent) {
                        if 1usize.saturating_add(visited_groups.len()) >= MAX_VISITED_NODES {
                            return Err(StoreError::TraversalLimitExceeded);
                        }
                        visited_groups.insert(parent.clone());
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
        let user_has_relationship = self.check_relationship_bounded(subject, relation, record)?;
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
