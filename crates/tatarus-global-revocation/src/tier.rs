//! The global revocation tier: aggregates per-cluster kills and tracks
//! cross-cluster propagation.
//!
//! The tier is the single source of truth for the global kill sequence.
//! It accepts kills from any cluster, assigns a monotonic global sequence
//! number, and tracks each cluster's propagation cursor.

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_revocation::{Operation, RevocationView};

use crate::cluster::{ClusterId, ClusterState, ClusterStatus};
use crate::error::GlobalRevocationError;
use crate::partition::{PartitionMode, PartitionPolicy};
use crate::propagation::{PropagationBatch, PropagationEntry};

/// Which cluster originated a kill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillOrigin {
    /// The cluster where the kill was first committed.
    pub cluster: ClusterId,
    /// The global sequence number assigned to this kill.
    pub global_sequence: u64,
}

/// The cross-cluster revocation view: a local `RevocationView` combined
/// with the global partition mode.
///
/// Enforcement uses this: a request is blocked if either the local view
/// says it is listed, or the partition mode forbids the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalView {
    /// The per-cluster revocation view from the local kill journal.
    pub local: RevocationView,
    /// The global partition mode for this cluster.
    pub partition_mode: PartitionMode,
}

impl GlobalView {
    /// Whether the request must be blocked.
    ///
    /// A request is blocked when:
    /// - the local kill journal lists it, OR
    /// - the local freshness forbids it, OR
    /// - the partition mode forbids it.
    #[must_use]
    pub fn blocked(&self, operation: Operation, live_tree: bool) -> bool {
        if self.local.listed {
            return true;
        }
        let freshness_ok = self.local.freshness.permits(operation, live_tree);
        let partition_ok = self.partition_mode.permits(operation, live_tree);
        !freshness_ok || !partition_ok
    }
}

const MAX_CLUSTERS: usize = 64;
const MAX_GLOBAL_KILLS: usize = 1_000_000;

/// The global revocation tier.
///
/// Pure logic: no I/O, no clocks. Callers supply timestamps.
#[derive(Debug)]
pub struct GlobalRevocationTier {
    clusters: BTreeMap<ClusterId, ClusterState>,
    kills: Vec<PropagationEntry>,
    next_sequence: u64,
    partition_policy: PartitionPolicy,
}

impl GlobalRevocationTier {
    /// Create an empty tier with the default partition policy.
    #[must_use]
    pub fn new() -> Self {
        Self {
            clusters: BTreeMap::new(),
            kills: Vec::new(),
            next_sequence: 1,
            partition_policy: PartitionPolicy::default_policy(),
        }
    }

    /// Create a tier with a custom partition policy.
    #[must_use]
    pub fn with_policy(policy: PartitionPolicy) -> Self {
        Self {
            partition_policy: policy,
            ..Self::new()
        }
    }

    /// Register a cluster.
    ///
    /// # Errors
    /// Returns an error if the cluster is already registered or the
    /// cluster limit is reached.
    pub fn register_cluster(&mut self, id: ClusterId) -> Result<(), GlobalRevocationError> {
        if self.clusters.contains_key(&id) {
            return Err(GlobalRevocationError::UnknownCluster);
        }
        if self.clusters.len() >= MAX_CLUSTERS {
            return Err(GlobalRevocationError::AtCapacity(MAX_CLUSTERS));
        }
        self.clusters.insert(id.clone(), ClusterState::new(id));
        Ok(())
    }

    /// Accept a kill from a cluster, assigning the next global sequence.
    ///
    /// # Errors
    /// Returns an error if the originating cluster is unknown or the
    /// global kill log is at capacity.
    pub fn accept_kill(
        &mut self,
        origin: &ClusterId,
        tenant: String,
        kind: String,
        value: String,
        record_digest: tatarus_core::Sha256Digest,
        now_epoch_ms: u64,
    ) -> Result<KillOrigin, GlobalRevocationError> {
        if !self.clusters.contains_key(origin) {
            return Err(GlobalRevocationError::UnknownCluster);
        }
        if self.kills.len() >= MAX_GLOBAL_KILLS {
            return Err(GlobalRevocationError::AtCapacity(MAX_GLOBAL_KILLS));
        }

        let seq = self.next_sequence;
        self.next_sequence = seq.checked_add(1).ok_or(
            GlobalRevocationError::AtCapacity(MAX_GLOBAL_KILLS),
        )?;

        self.kills.push(PropagationEntry {
            global_sequence: seq,
            origin_cluster: origin.clone(),
            tenant,
            kind,
            value,
            record_digest,
            accepted_epoch_ms: now_epoch_ms,
        });

        Ok(KillOrigin {
            cluster: origin.clone(),
            global_sequence: seq,
        })
    }

    /// Build a propagation batch for a cluster: all kills it has not yet
    /// acknowledged, in global-sequence order.
    ///
    /// # Errors
    /// Returns an error if the cluster is unknown.
    pub fn pending_for(
        &self,
        cluster: &ClusterId,
    ) -> Result<PropagationBatch, GlobalRevocationError> {
        let state = self
            .clusters
            .get(cluster)
            .ok_or(GlobalRevocationError::UnknownCluster)?;

        let cursor = state.last_ack_sequence();
        let entries: Vec<PropagationEntry> = self
            .kills
            .iter()
            .filter(|e| e.global_sequence > cursor)
            .cloned()
            .collect();

        PropagationBatch::new(entries).ok_or(GlobalRevocationError::NonContiguous {
            expected: cursor.saturating_add(1),
            got: 0,
        })
    }

    /// Record that a cluster acknowledged kills up to and including
    /// this global sequence.
    ///
    /// # Errors
    /// Returns an error if the cluster is unknown or the sequence is
    /// non-contiguous with the cluster's last acknowledged sequence.
    pub fn acknowledge(
        &mut self,
        cluster: &ClusterId,
        sequence: u64,
        now_epoch_ms: u64,
    ) -> Result<(), GlobalRevocationError> {
        let state = self
            .clusters
            .get_mut(cluster)
            .ok_or(GlobalRevocationError::UnknownCluster)?;

        state.acknowledge(sequence, now_epoch_ms);
        Ok(())
    }

    /// Record that a cluster made contact but is not fully caught up.
    ///
    /// # Errors
    /// Returns an error if the cluster is unknown.
    pub fn mark_behind(
        &mut self,
        cluster: &ClusterId,
        now_epoch_ms: u64,
    ) -> Result<(), GlobalRevocationError> {
        let state = self
            .clusters
            .get_mut(cluster)
            .ok_or(GlobalRevocationError::UnknownCluster)?;

        let pending = self
            .kills
            .last()
            .map(|e| e.global_sequence.saturating_sub(state.last_ack_sequence()))
            .unwrap_or(0);

        state.mark_behind(pending, now_epoch_ms);
        Ok(())
    }

    /// Re-evaluate all clusters' status given the current time.
    pub fn evaluate_all(&mut self, now_epoch_ms: u64) {
        let unreachable_after = self.partition_policy.degraded_after;
        let partition_after = self.partition_policy.partition_after;
        for state in self.clusters.values_mut() {
            state.evaluate(now_epoch_ms, unreachable_after, partition_after);
        }
    }

    /// The partition mode for a specific cluster.
    ///
    /// Uses the cluster's last contact time and the tier's partition policy.
    #[must_use]
    pub fn partition_mode_for(
        &self,
        cluster: &ClusterId,
        now_epoch_ms: u64,
    ) -> PartitionMode {
        let Some(state) = self.clusters.get(cluster) else {
            return PartitionMode::HardPartitioned;
        };

        let elapsed = state
            .last_contact_epoch_ms()
            .map(|last| Duration::from_millis(now_epoch_ms.saturating_sub(last)));

        self.partition_policy.mode_for_elapsed(elapsed)
    }

    /// Build a `GlobalView` for enforcement at a specific cluster.
    #[must_use]
    pub fn view_for(
        &self,
        cluster: &ClusterId,
        local_view: RevocationView,
        now_epoch_ms: u64,
    ) -> GlobalView {
        GlobalView {
            local: local_view,
            partition_mode: self.partition_mode_for(cluster, now_epoch_ms),
        }
    }

    /// The status of a cluster.
    #[must_use]
    pub fn cluster_status(&self, cluster: &ClusterId) -> Option<ClusterStatus> {
        self.clusters.get(cluster).map(|s| s.status())
    }

    /// The number of registered clusters.
    #[must_use]
    pub fn cluster_count(&self) -> usize {
        self.clusters.len()
    }

    /// The current global sequence (the last assigned, or 0 if empty).
    #[must_use]
    pub fn head_sequence(&self) -> u64 {
        self.next_sequence.saturating_sub(1)
    }

    /// Total kills in the global log.
    #[must_use]
    pub fn kill_count(&self) -> usize {
        self.kills.len()
    }
}

impl Default for GlobalRevocationTier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_revocation::Freshness;

    fn digest(data: &[u8]) -> tatarus_core::Sha256Digest {
        tatarus_crypto::sha256(data)
    }

    fn make_tier() -> (GlobalRevocationTier, ClusterId, ClusterId) {
        let mut tier = GlobalRevocationTier::new();
        let c1 = ClusterId::parse("us-east").unwrap();
        let c2 = ClusterId::parse("eu-west").unwrap();
        tier.register_cluster(c1.clone()).unwrap();
        tier.register_cluster(c2.clone()).unwrap();
        (tier, c1, c2)
    }

    #[test]
    fn accept_kill_assigns_sequence() {
        let (mut tier, c1, _c2) = make_tier();
        let origin = tier
            .accept_kill(&c1, "t".into(), "k".into(), "v".into(), digest(b"r"), 1000)
            .unwrap();
        assert_eq!(origin.global_sequence, 1);
        assert_eq!(tier.head_sequence(), 1);
        assert_eq!(tier.kill_count(), 1);
    }

    #[test]
    fn pending_returns_unacked_kills() {
        let (mut tier, c1, c2) = make_tier();
        tier.accept_kill(&c1, "t".into(), "k".into(), "v1".into(), digest(b"1"), 1000)
            .unwrap();
        tier.accept_kill(&c1, "t".into(), "k".into(), "v2".into(), digest(b"2"), 1001)
            .unwrap();

        let batch = tier.pending_for(&c2).unwrap();
        assert_eq!(batch.len(), 2);

        tier.acknowledge(&c2, 1, 1002).unwrap();
        let batch = tier.pending_for(&c2).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch.first_sequence(), Some(2));
    }

    #[test]
    fn unknown_cluster_is_rejected() {
        let mut tier = GlobalRevocationTier::new();
        let unknown = ClusterId::parse("unknown").unwrap();
        assert!(tier
            .accept_kill(&unknown, "t".into(), "k".into(), "v".into(), digest(b"r"), 0)
            .is_err());
    }

    #[test]
    fn partition_mode_degrades_with_time() {
        let (mut tier, c1, _c2) = make_tier();
        tier.acknowledge(&c1, 0, 1000).unwrap();

        assert_eq!(
            tier.partition_mode_for(&c1, 1001),
            PartitionMode::Connected
        );
        assert_eq!(
            tier.partition_mode_for(&c1, 7000),
            PartitionMode::Degraded
        );
        assert_eq!(
            tier.partition_mode_for(&c1, 32_000),
            PartitionMode::Partitioned
        );
        assert_eq!(
            tier.partition_mode_for(&c1, 1_000_000),
            PartitionMode::HardPartitioned
        );
    }

    #[test]
    fn global_view_blocks_on_listed() {
        let view = GlobalView {
            local: RevocationView {
                listed: true,
                freshness: Freshness::Fresh,
                tree_predates_heartbeat: true,
            },
            partition_mode: PartitionMode::Connected,
        };
        assert!(view.blocked(Operation::ReadOnly, true));
    }

    #[test]
    fn global_view_blocks_on_partition() {
        let view = GlobalView {
            local: RevocationView {
                listed: false,
                freshness: Freshness::Fresh,
                tree_predates_heartbeat: true,
            },
            partition_mode: PartitionMode::Partitioned,
        };
        assert!(view.blocked(Operation::NewDelegation, true));
        assert!(!view.blocked(Operation::ReadOnly, true));
    }

    #[test]
    fn global_view_allows_when_all_clear() {
        let view = GlobalView {
            local: RevocationView {
                listed: false,
                freshness: Freshness::Fresh,
                tree_predates_heartbeat: true,
            },
            partition_mode: PartitionMode::Connected,
        };
        assert!(!view.blocked(Operation::HighImpact, false));
    }

    #[test]
    fn evaluate_all_transitions_clusters() {
        let (mut tier, c1, c2) = make_tier();
        tier.acknowledge(&c1, 0, 1000).unwrap();
        tier.acknowledge(&c2, 0, 1000).unwrap();

        tier.evaluate_all(50_000);

        assert_eq!(
            tier.cluster_status(&c1),
            Some(ClusterStatus::Partitioned)
        );
        assert_eq!(
            tier.cluster_status(&c2),
            Some(ClusterStatus::Partitioned)
        );
    }
}
