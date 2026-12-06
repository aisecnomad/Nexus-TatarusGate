//! Partition mode: what a cluster may do when it cannot reach the global tier.
//!
//! Safety under partition follows one rule: a partitioned cluster can never
//! grant more authority than it had at the moment it lost contact. It may
//! still serve reads and continue live delegation trees, but it cannot
//! create new delegations or dispatch high-impact actions.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_revocation::Operation;

/// What a cluster may do when it cannot reach the global tier.
///
/// The modes are ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PartitionMode {
    /// Normal operation: the global tier is reachable and current.
    Connected,
    /// The cluster can reach the global tier but is behind on propagation.
    /// All operations are permitted, but new kills may not have arrived yet.
    Degraded,
    /// The cluster cannot reach the global tier. New delegations and
    /// high-impact actions are refused. Reads and additive writes on
    /// existing live trees may continue.
    Partitioned,
    /// The cluster has been partitioned beyond the hard deadline. Only
    /// read-only operations on live trees may continue.
    HardPartitioned,
}

impl PartitionMode {
    /// Whether an operation is permitted in this partition mode.
    ///
    /// A tree must be live (started before the last known-good heartbeat)
    /// for restricted modes to allow anything.
    #[must_use]
    pub fn permits(self, operation: Operation, live_tree: bool) -> bool {
        match self {
            Self::Connected | Self::Degraded => true,
            Self::Partitioned => {
                live_tree
                    && matches!(
                        operation,
                        Operation::ReadOnly | Operation::AdditiveInternalWrite
                    )
            }
            Self::HardPartitioned => live_tree && matches!(operation, Operation::ReadOnly),
        }
    }
}

/// Thresholds that govern when a cluster transitions between partition modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionPolicy {
    /// After this duration without contact, the cluster is `Unreachable`
    /// and enters `PartitionMode::Partitioned`.
    pub partition_after: Duration,
    /// After this duration without contact, the cluster enters
    /// `PartitionMode::HardPartitioned`.
    pub hard_partition_after: Duration,
    /// After this duration behind on propagation, the cluster is `Degraded`.
    pub degraded_after: Duration,
}

impl PartitionPolicy {
    /// A policy with the architecture specification's default thresholds.
    ///
    /// - Partition after 30 seconds without contact
    /// - Hard partition after 15 minutes without contact
    /// - Degraded after 5 seconds behind
    #[must_use]
    pub fn default_policy() -> Self {
        Self {
            partition_after: Duration::from_secs(30),
            hard_partition_after: Duration::from_secs(15 * 60),
            degraded_after: Duration::from_secs(5),
        }
    }

    /// Determine the partition mode for a cluster given the elapsed time
    /// since its last global-tier contact.
    #[must_use]
    pub fn mode_for_elapsed(&self, elapsed: Option<Duration>) -> PartitionMode {
        let Some(elapsed) = elapsed else {
            return PartitionMode::HardPartitioned;
        };
        if elapsed >= self.hard_partition_after {
            PartitionMode::HardPartitioned
        } else if elapsed >= self.partition_after {
            PartitionMode::Partitioned
        } else if elapsed >= self.degraded_after {
            PartitionMode::Degraded
        } else {
            PartitionMode::Connected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connected_permits_everything() {
        for op in [
            Operation::ReadOnly,
            Operation::AdditiveInternalWrite,
            Operation::DestructiveWrite,
            Operation::HighImpact,
            Operation::NewDelegation,
        ] {
            assert!(PartitionMode::Connected.permits(op, false));
            assert!(PartitionMode::Connected.permits(op, true));
        }
    }

    #[test]
    fn partitioned_restricts_to_reads_and_additive_on_live_trees() {
        assert!(PartitionMode::Partitioned.permits(Operation::ReadOnly, true));
        assert!(PartitionMode::Partitioned.permits(Operation::AdditiveInternalWrite, true));
        assert!(!PartitionMode::Partitioned.permits(Operation::DestructiveWrite, true));
        assert!(!PartitionMode::Partitioned.permits(Operation::HighImpact, true));
        assert!(!PartitionMode::Partitioned.permits(Operation::NewDelegation, true));
        assert!(!PartitionMode::Partitioned.permits(Operation::ReadOnly, false));
    }

    #[test]
    fn hard_partitioned_restricts_to_reads_on_live_trees() {
        assert!(PartitionMode::HardPartitioned.permits(Operation::ReadOnly, true));
        assert!(!PartitionMode::HardPartitioned.permits(Operation::AdditiveInternalWrite, true));
        assert!(!PartitionMode::HardPartitioned.permits(Operation::ReadOnly, false));
    }

    #[test]
    fn policy_classifies_elapsed_time() {
        let policy = PartitionPolicy::default_policy();
        assert_eq!(
            policy.mode_for_elapsed(Some(Duration::from_secs(1))),
            PartitionMode::Connected
        );
        assert_eq!(
            policy.mode_for_elapsed(Some(Duration::from_secs(10))),
            PartitionMode::Degraded
        );
        assert_eq!(
            policy.mode_for_elapsed(Some(Duration::from_secs(60))),
            PartitionMode::Partitioned
        );
        assert_eq!(
            policy.mode_for_elapsed(Some(Duration::from_secs(1000))),
            PartitionMode::HardPartitioned
        );
        assert_eq!(
            policy.mode_for_elapsed(None),
            PartitionMode::HardPartitioned
        );
    }
}
