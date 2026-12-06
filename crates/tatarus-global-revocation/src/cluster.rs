//! Cluster identity and health state.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::GlobalRevocationError;

/// Identifies one cluster in the global tier.
///
/// The form is an RFC 1123 DNS label: 1 to 63 characters of lowercase
/// letters, digits and hyphens, starting and ending with a letter or digit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClusterId(String);

impl ClusterId {
    /// Parses a cluster identifier.
    ///
    /// # Errors
    /// Returns an error when the value is not an RFC 1123 label.
    pub fn parse(s: &str) -> Result<Self, GlobalRevocationError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(GlobalRevocationError::InvalidClusterId);
        }
        let edges_ok = bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let all_ok = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if !edges_ok || !all_ok {
            return Err(GlobalRevocationError::InvalidClusterId);
        }
        Ok(Self(s.to_owned()))
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ClusterId {
    type Err = GlobalRevocationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for ClusterId {
    type Error = GlobalRevocationError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<ClusterId> for String {
    fn from(v: ClusterId) -> String {
        v.0
    }
}

/// The connectivity status of a cluster from the global tier's perspective.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClusterStatus {
    /// The cluster is reachable and its journal is current.
    Healthy,
    /// The cluster is reachable but behind on propagation.
    Behind {
        /// How many kills the cluster has not yet acknowledged.
        pending_kills: u64,
    },
    /// The cluster has not responded within the heartbeat window.
    Unreachable,
    /// The cluster has been unreachable long enough to enter partition mode.
    Partitioned,
}

impl ClusterStatus {
    /// Whether the cluster is in a degraded state.
    #[must_use]
    pub fn is_degraded(self) -> bool {
        matches!(self, Self::Behind { .. } | Self::Unreachable | Self::Partitioned)
    }
}

/// The full state of a cluster as the global tier tracks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterState {
    id: ClusterId,
    status: ClusterStatus,
    last_ack_sequence: u64,
    last_contact_epoch_ms: Option<u64>,
    partition_entered_epoch_ms: Option<u64>,
}

impl ClusterState {
    /// Create a new cluster state starting as healthy.
    pub(crate) fn new(id: ClusterId) -> Self {
        Self {
            id,
            status: ClusterStatus::Healthy,
            last_ack_sequence: 0,
            last_contact_epoch_ms: None,
            partition_entered_epoch_ms: None,
        }
    }

    /// The cluster's identifier.
    #[must_use]
    pub fn id(&self) -> &ClusterId {
        &self.id
    }

    /// The current connectivity status.
    #[must_use]
    pub fn status(&self) -> ClusterStatus {
        self.status
    }

    /// The sequence number of the last kill this cluster acknowledged.
    #[must_use]
    pub fn last_ack_sequence(&self) -> u64 {
        self.last_ack_sequence
    }

    /// When the cluster last made contact, as epoch milliseconds.
    #[must_use]
    pub fn last_contact_epoch_ms(&self) -> Option<u64> {
        self.last_contact_epoch_ms
    }

    /// Record that the cluster acknowledged kills up to and including this
    /// sequence number.
    pub(crate) fn acknowledge(&mut self, sequence: u64, now_epoch_ms: u64) {
        if sequence > self.last_ack_sequence {
            self.last_ack_sequence = sequence;
        }
        self.last_contact_epoch_ms = Some(now_epoch_ms);
        self.partition_entered_epoch_ms = None;
        self.status = ClusterStatus::Healthy;
    }

    /// Mark the cluster as behind: reachable but not fully caught up.
    pub(crate) fn mark_behind(&mut self, pending: u64, now_epoch_ms: u64) {
        self.last_contact_epoch_ms = Some(now_epoch_ms);
        self.partition_entered_epoch_ms = None;
        self.status = ClusterStatus::Behind {
            pending_kills: pending,
        };
    }

    /// Evaluate the cluster's status given the current time and thresholds.
    pub(crate) fn evaluate(
        &mut self,
        now_epoch_ms: u64,
        unreachable_after: Duration,
        partition_after: Duration,
    ) {
        let last = match self.last_contact_epoch_ms {
            Some(t) => t,
            None => {
                self.status = ClusterStatus::Partitioned;
                self.partition_entered_epoch_ms
                    .get_or_insert(now_epoch_ms);
                return;
            }
        };

        let elapsed_ms = now_epoch_ms.saturating_sub(last);
        let elapsed = Duration::from_millis(elapsed_ms);

        if elapsed >= partition_after {
            self.status = ClusterStatus::Partitioned;
            self.partition_entered_epoch_ms
                .get_or_insert(now_epoch_ms);
        } else if elapsed >= unreachable_after {
            self.status = ClusterStatus::Unreachable;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_id_accepts_rfc1123_labels() {
        for ok in ["us-east-1", "prod", "cluster01", "a"] {
            assert!(ClusterId::parse(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn cluster_id_rejects_bad_labels() {
        for bad in ["", "-bad", "bad-", "Bad", "a_b", "a b", &"a".repeat(64)] {
            assert!(ClusterId::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cluster_id_round_trips_through_serde() {
        let id = ClusterId::parse("us-east-1").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        let back: ClusterId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, back);
    }

    #[test]
    fn acknowledge_resets_to_healthy() {
        let mut state = ClusterState::new(ClusterId::parse("c1").unwrap());
        state.status = ClusterStatus::Partitioned;
        state.partition_entered_epoch_ms = Some(1000);
        state.acknowledge(5, 2000);
        assert_eq!(state.status(), ClusterStatus::Healthy);
        assert_eq!(state.last_ack_sequence(), 5);
        assert!(state.partition_entered_epoch_ms.is_none());
    }

    #[test]
    fn evaluate_transitions_through_states() {
        let mut state = ClusterState::new(ClusterId::parse("c1").unwrap());
        state.last_contact_epoch_ms = Some(1000);

        state.evaluate(2000, Duration::from_millis(500), Duration::from_millis(5000));
        assert_eq!(state.status(), ClusterStatus::Unreachable);

        state.evaluate(7000, Duration::from_millis(500), Duration::from_millis(5000));
        assert_eq!(state.status(), ClusterStatus::Partitioned);
    }

    #[test]
    fn no_contact_means_partitioned() {
        let mut state = ClusterState::new(ClusterId::parse("c1").unwrap());
        state.evaluate(1000, Duration::from_millis(500), Duration::from_millis(5000));
        assert_eq!(state.status(), ClusterStatus::Partitioned);
    }
}
