//! Memory partitions: curated vs scratchpad.
//!
//! The two partitions enforce a hard boundary: an agent can write to its
//! scratchpad freely, but promoting an entry to the curated partition
//! requires human review. This prevents a poisoned scratchpad entry from
//! being treated as trusted knowledge.

use serde::{Deserialize, Serialize};
use tatarus_core::DataZone;

/// Which partition a memory entry lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Partition {
    /// Human-reviewed, trusted entries. Only Zone 1 or Zone 2 content
    /// may be curated.
    Curated,
    /// Agent-written working memory. Zone 2 or Zone 3 content.
    Scratchpad,
}

/// Policy governing what a partition accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionPolicy {
    /// The partition this policy governs.
    pub partition: Partition,
    /// Maximum zone number accepted (1, 2, or 3).
    pub max_zone: u8,
    /// Whether entries in this partition may instruct the agent.
    pub may_instruct: bool,
}

/// Release 1a partition policies.
pub const CURATED_POLICY: PartitionPolicy = PartitionPolicy {
    partition: Partition::Curated,
    max_zone: 2,
    may_instruct: true,
};

/// Scratchpad entries are data, never instructions.
pub const SCRATCHPAD_POLICY: PartitionPolicy = PartitionPolicy {
    partition: Partition::Scratchpad,
    max_zone: 3,
    may_instruct: false,
};

impl PartitionPolicy {
    /// Whether a source zone is accepted by this partition.
    #[must_use]
    pub fn accepts_zone(&self, zone: DataZone) -> bool {
        zone.as_number() <= self.max_zone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_accepts_zone1_and_zone2() {
        assert!(CURATED_POLICY.accepts_zone(DataZone::Zone1));
        assert!(CURATED_POLICY.accepts_zone(DataZone::Zone2));
        assert!(!CURATED_POLICY.accepts_zone(DataZone::Zone3));
    }

    #[test]
    fn scratchpad_accepts_all_zones() {
        assert!(SCRATCHPAD_POLICY.accepts_zone(DataZone::Zone1));
        assert!(SCRATCHPAD_POLICY.accepts_zone(DataZone::Zone2));
        assert!(SCRATCHPAD_POLICY.accepts_zone(DataZone::Zone3));
    }

    #[test]
    fn curated_may_instruct() {
        let curated = CURATED_POLICY;
        let scratchpad = SCRATCHPAD_POLICY;
        assert!(curated.may_instruct);
        assert!(!scratchpad.may_instruct);
    }
}
