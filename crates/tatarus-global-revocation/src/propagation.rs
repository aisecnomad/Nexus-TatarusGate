//! Propagation records: what travels between the global tier and each cluster.
//!
//! Each kill committed to the global tier is assigned a monotonic global
//! sequence number. A cluster's propagation cursor is the highest global
//! sequence it has acknowledged. The global tier sends entries starting
//! from cursor + 1; the cluster acknowledges them in order.

use serde::{Deserialize, Serialize};

use tatarus_core::Sha256Digest;

use crate::cluster::ClusterId;

/// A kill entry as it travels in the global propagation stream.
///
/// It carries the global sequence, the originating cluster, the selector
/// that identifies what was revoked, and a digest of the original signed
/// kill record for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropagationEntry {
    /// The global sequence number assigned by the tier.
    pub global_sequence: u64,
    /// The cluster where the kill was first committed.
    pub origin_cluster: ClusterId,
    /// The selector: tenant, kind, and value.
    pub tenant: String,
    /// The kind of identity revoked.
    pub kind: String,
    /// The exact identifier.
    pub value: String,
    /// SHA-256 digest of the original signed kill record.
    pub record_digest: Sha256Digest,
    /// Epoch milliseconds when the global tier accepted this kill.
    pub accepted_epoch_ms: u64,
}

/// The outcome of delivering a propagation entry to a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationOutcome {
    /// The cluster accepted and applied the kill.
    Applied,
    /// The cluster already had this kill (idempotent).
    AlreadyPresent,
    /// The cluster could not be reached.
    Unreachable,
    /// The cluster rejected the entry (signature or digest mismatch).
    Rejected,
}

/// A record of one propagation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropagationRecord {
    /// The global sequence of the entry that was propagated.
    pub global_sequence: u64,
    /// The cluster the entry was sent to.
    pub target_cluster: ClusterId,
    /// When the propagation was attempted, as epoch milliseconds.
    pub attempted_epoch_ms: u64,
    /// When the propagation was acknowledged, if it was.
    pub acknowledged_epoch_ms: Option<u64>,
    /// The elapsed time from global acceptance to cluster acknowledgment,
    /// in milliseconds. This is what the 5-second cross-cluster target
    /// measures.
    pub propagation_latency_ms: Option<u64>,
}

impl PropagationRecord {
    /// Whether propagation met the cross-cluster target.
    #[must_use]
    pub fn within_target(&self, target_ms: u64) -> bool {
        self.propagation_latency_ms
            .is_some_and(|latency| latency <= target_ms)
    }
}

/// A batch of propagation entries for a cluster, starting from its cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationBatch {
    /// The entries in global-sequence order.
    entries: Vec<PropagationEntry>,
}

impl PropagationBatch {
    /// Build a batch from entries that must be in ascending global-sequence
    /// order and contiguous.
    ///
    /// # Errors
    /// Returns `None` if the entries are empty, out of order, or
    /// non-contiguous.
    #[must_use]
    pub fn new(entries: Vec<PropagationEntry>) -> Option<Self> {
        if entries.is_empty() {
            return Some(Self { entries });
        }
        for pair in entries.windows(2) {
            let (Some(a), Some(b)) = (pair.first(), pair.get(1)) else {
                return None;
            };
            if b.global_sequence != a.global_sequence.checked_add(1)? {
                return None;
            }
        }
        Some(Self { entries })
    }

    /// The entries in this batch.
    #[must_use]
    pub fn entries(&self) -> &[PropagationEntry] {
        &self.entries
    }

    /// Whether the batch is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// The first global sequence in the batch, if non-empty.
    #[must_use]
    pub fn first_sequence(&self) -> Option<u64> {
        self.entries.first().map(|e| e.global_sequence)
    }

    /// The last global sequence in the batch, if non-empty.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.entries.last().map(|e| e.global_sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(data: &[u8]) -> Sha256Digest {
        tatarus_crypto::sha256(data)
    }

    fn entry(seq: u64) -> PropagationEntry {
        PropagationEntry {
            global_sequence: seq,
            origin_cluster: ClusterId::parse("origin").unwrap(),
            tenant: "test-tenant".into(),
            kind: "transaction".into(),
            value: format!("tx-{seq}"),
            record_digest: digest(format!("record-{seq}").as_bytes()),
            accepted_epoch_ms: 1000_u64.saturating_add(seq.saturating_mul(100)),
        }
    }

    #[test]
    fn batch_accepts_contiguous_entries() {
        let batch = PropagationBatch::new(vec![entry(1), entry(2), entry(3)]);
        assert!(batch.is_some());
        let batch = batch.unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.first_sequence(), Some(1));
        assert_eq!(batch.last_sequence(), Some(3));
    }

    #[test]
    fn batch_rejects_non_contiguous_entries() {
        assert!(PropagationBatch::new(vec![entry(1), entry(3)]).is_none());
    }

    #[test]
    fn batch_accepts_empty() {
        let batch = PropagationBatch::new(vec![]);
        assert!(batch.is_some());
        assert!(batch.unwrap().is_empty());
    }

    #[test]
    fn propagation_record_checks_target() {
        let record = PropagationRecord {
            global_sequence: 1,
            target_cluster: ClusterId::parse("c1").unwrap(),
            attempted_epoch_ms: 1000,
            acknowledged_epoch_ms: Some(1003),
            propagation_latency_ms: Some(3000),
        };
        assert!(record.within_target(5000));
        assert!(!record.within_target(2000));

        let no_ack = PropagationRecord {
            acknowledged_epoch_ms: None,
            propagation_latency_ms: None,
            ..record
        };
        assert!(!no_ack.within_target(5000));
    }
}
