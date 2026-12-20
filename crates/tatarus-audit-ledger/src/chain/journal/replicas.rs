//! Remember WAL observations independently of the WAL replicas. A quorum cannot
//! replace the complete union in an audit or hide a previously seen statement.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{frame_fields, sha256};
use tatarus_wal::{
    ReplicaUnion,
    reconcile::{Attested, VerifiedRecords},
    wire::HealthReport,
};

use super::{DurableAuditLedger, Error, Event, JournalHead};
use crate::{LedgerReconciliationReport, reconcile_bridge::reconcile_verified_records};

/// Metadata accompanying a completed scan. Inspect the returned reconciliation report
/// and per-replica health independently. Retain the full report outside this journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanEvidence {
    /// The exact journal prefix reconciled against these replicas.
    pub receipts_through: JournalHead,
    /// Trusted comparison time.
    pub at: UnixMillis,
    /// Replica positions and recovery counters, including interrupted writes.
    pub heads: BTreeMap<SpiffeId, HealthReport>,
    /// Number of distinct reconciliation alerts.
    pub alerts: usize,
    /// Number of WAL discrepancies.
    pub findings: usize,
    /// Number of statement copies rejected by the union reader after grouping.
    pub unverified: usize,
}

#[derive(Default)]
pub(super) struct History {
    last: Option<ScanEvidence>,
    seen: BTreeSet<Sha256Digest>,
}

fn attribution_v2<T>(record: &Attested<T>) -> Sha256Digest {
    let writer = record.writer();
    let (instance_kind, instance_id): (&[u8], &[u8]) = match (writer.pod_uid(), writer.key_id()) {
        (Some(pod), _) => (b"pod", pod.as_str().as_bytes()),
        (None, Some(kid)) => (b"key", kid.as_str().as_bytes()),
        (None, None) => (b"none", b""),
    };
    sha256(&frame_fields(&[
        b"tatarusgate/audit-wal-writer/v2",
        record.digest().as_bytes(),
        writer.workload().as_str().as_bytes(),
        instance_kind,
        instance_id,
    ]))
}

/// Legacy 4-field `v1` attribution layout persisted by pre-upgrade journals (`R2-M6`).
fn attribution_v1_legacy<T>(record: &Attested<T>) -> Sha256Digest {
    let writer = record.writer();
    sha256(&frame_fields(&[
        b"tatarusgate/audit-wal-writer/v1",
        record.digest().as_bytes(),
        writer.workload().as_str().as_bytes(),
        writer.pod_uid().map_or("", |pod| pod.as_str()).as_bytes(),
    ]))
}

/// Transitional 5-field `v1` attribution layout emitted prior to the `v2` domain bump (`R2-M6`).
fn attribution_v1_five_field<T>(record: &Attested<T>) -> Sha256Digest {
    let writer = record.writer();
    let (instance_kind, instance_id): (&[u8], &[u8]) = match (writer.pod_uid(), writer.key_id()) {
        (Some(pod), _) => (b"pod", pod.as_str().as_bytes()),
        (None, Some(kid)) => (b"key", kid.as_str().as_bytes()),
        (None, None) => (b"none", b""),
    };
    sha256(&frame_fields(&[
        b"tatarusgate/audit-wal-writer/v1",
        record.digest().as_bytes(),
        writer.workload().as_str().as_bytes(),
        instance_kind,
        instance_id,
    ]))
}

struct ObservedSet {
    v2: BTreeSet<Sha256Digest>,
    legacy: BTreeSet<Sha256Digest>,
}

fn collect_attributions<T>(records: &[Attested<T>], out: &mut ObservedSet) {
    for record in records {
        out.v2.insert(attribution_v2(record));
        out.legacy.insert(attribution_v1_legacy(record));
        out.legacy.insert(attribution_v1_five_field(record));
    }
}

fn observations(records: &VerifiedRecords) -> ObservedSet {
    let mut out = ObservedSet {
        v2: BTreeSet::new(),
        legacy: BTreeSet::new(),
    };
    collect_attributions(&records.task_grants, &mut out);
    collect_attributions(&records.intents, &mut out);
    collect_attributions(&records.mints, &mut out);
    collect_attributions(&records.outcomes, &mut out);
    collect_attributions(&records.approval_uses, &mut out);
    collect_attributions(&records.revocations, &mut out);
    out
}

impl History {
    fn check(&self, next: &ScanEvidence, observed: &ObservedSet) -> Result<(), Error> {
        if self
            .seen
            .iter()
            .any(|digest| !observed.v2.contains(digest) && !observed.legacy.contains(digest))
            || next.heads.is_empty()
            || next.heads.iter().any(|(id, h)| *id != h.replica)
        {
            return Err(Error::ReplicaRegression);
        }
        if let Some(last) = &self.last
            && (last.at > next.at
                || last.heads.len() != next.heads.len()
                || last.heads.iter().any(|(id, old)| {
                    next.heads
                        .get(id)
                        .is_none_or(|r| r.last_position < old.last_position)
                }))
        {
            return Err(Error::ReplicaRegression);
        }
        Ok(())
    }

    pub(super) fn record(&mut self, scan: ScanEvidence, added: Vec<Sha256Digest>) {
        self.seen.extend(added);
        self.last = Some(scan);
    }

    pub(super) fn record_upgrade(
        &mut self,
        scan: ScanEvidence,
        added: Vec<Sha256Digest>,
        retired: Vec<Sha256Digest>,
    ) -> Result<(), Error> {
        if retired
            .iter()
            .any(|digest| !self.seen.contains(digest) || added.contains(digest))
        {
            return Err(Error::Mismatch);
        }
        for digest in &retired {
            self.seen.remove(digest);
        }
        self.seen.extend(added);
        self.last = Some(scan);
        Ok(())
    }
}

impl DurableAuditLedger<'_> {
    /// Check all configured replicas and reconcile grants, mints and effects against
    /// durable receipts. Build the union with the trusted deployment's UnionReader.
    /// Pass the expected replica identities from configuration independently of the scan.
    /// An Ok result still requires checking the returned report and health counters.
    ///
    /// # Errors
    /// Refuses membership changes, decreasing heads, backwards time, missing previously
    /// verified statements and persistence failures. Does not prove per-replica order.
    pub fn reconcile_union(
        &mut self,
        union: &ReplicaUnion,
        expected: &BTreeSet<SpiffeId>,
        at: UnixMillis,
    ) -> Result<LedgerReconciliationReport, Error> {
        self.ready()?;
        if !union.heads().keys().eq(expected.iter()) {
            return Err(Error::ReplicaRegression);
        }
        let report =
            reconcile_verified_records(&self.ledger, union.records(), union.unverified(), at);
        let scan = ScanEvidence {
            receipts_through: self.head()?,
            at,
            heads: union.heads().clone(),
            alerts: report.alerts.len(),
            findings: report.wal_findings.len(),
            unverified: union.unverified().len(),
        };
        let observed = observations(union.records());
        self.history.check(&scan, &observed)?;
        let added: Vec<Sha256Digest> = observed
            .v2
            .difference(&self.history.seen)
            .copied()
            .collect();
        let retired: Vec<Sha256Digest> = self
            .history
            .seen
            .intersection(&observed.legacy)
            .filter(|digest| !observed.v2.contains(*digest))
            .copied()
            .collect();
        if retired.is_empty() {
            let event = Event::Scan(scan, added);
            let encoded = super::storage::encode(&event)?;
            let Event::Scan(scan, added) = event else {
                return Err(Error::Encoding);
            };
            self.persist(&encoded)?;
            self.history.record(scan, added);
        } else {
            let event = Event::ScanUpgrade {
                scan,
                added,
                retired,
            };
            let encoded = super::storage::encode(&event)?;
            let Event::ScanUpgrade {
                scan,
                added,
                retired,
            } = event
            else {
                return Err(Error::Encoding);
            };
            self.persist(&encoded)?;
            self.history.record_upgrade(scan, added, retired)?;
        }
        Ok(report)
    }

    /// Last committed scan. It is historical, even if new receipts have arrived.
    ///
    /// # Errors
    /// Refuses to expose uncertain state after a failed write.
    pub fn last_scan(&self) -> Result<Option<&ScanEvidence>, Error> {
        self.ready()?;
        Ok(self.history.last.as_ref())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_scan(at_ms: i64) -> ScanEvidence {
        let replica = SpiffeId::parse("spiffe://tatarus.local/ns/audit/sa/wal-1").unwrap();
        ScanEvidence {
            receipts_through: JournalHead {
                bytes: 1,
                digest: sha256(b"head"),
            },
            at: UnixMillis(at_ms),
            heads: BTreeMap::from([(
                replica.clone(),
                HealthReport {
                    replica,
                    last_position: 1,
                    dropped_bytes_at_open: 0,
                    conflicts_refused: 0,
                    access_version: 1,
                    access_digest: sha256(b"access"),
                },
            )]),
            alerts: 0,
            findings: 0,
            unverified: 0,
        }
    }

    #[test]
    fn record_upgrade_retires_legacy_v1_and_blocks_key_id_substitution() {
        let legacy_v1 = sha256(b"legacy-v1-4field");
        let v2_key1 = sha256(b"v2-key-1");
        let v2_key2 = sha256(b"v2-key-2");

        let mut history = History::default();
        history.record(sample_scan(1_000), vec![legacy_v1]);

        let scan1 = sample_scan(2_000);
        let obs_key1 = ObservedSet {
            v2: BTreeSet::from([v2_key1]),
            legacy: BTreeSet::from([legacy_v1]),
        };
        history.check(&scan1, &obs_key1).unwrap();
        history
            .record_upgrade(scan1, vec![v2_key1], vec![legacy_v1])
            .unwrap();
        assert!(!history.seen.contains(&legacy_v1));
        assert!(history.seen.contains(&v2_key1));

        // Replacing key_id="k1" with key_id="k2" keeps legacy_v1 identical,
        // but must fail closed because legacy_v1 was durably retired.
        let scan2 = sample_scan(3_000);
        let obs_key2 = ObservedSet {
            v2: BTreeSet::from([v2_key2]),
            legacy: BTreeSet::from([legacy_v1]),
        };
        assert!(matches!(
            history.check(&scan2, &obs_key2),
            Err(Error::ReplicaRegression)
        ));

        // Retiring an unseen digest or one also in `added` must fail closed.
        assert!(matches!(
            history.record_upgrade(sample_scan(4_000), vec![v2_key2], vec![legacy_v1]),
            Err(Error::Mismatch)
        ));
        assert!(matches!(
            history.record_upgrade(sample_scan(4_000), vec![v2_key2], vec![v2_key2]),
            Err(Error::Mismatch)
        ));
    }

    #[test]
    fn scan_upgrade_event_roundtrips_json() {
        let event = Event::ScanUpgrade {
            scan: sample_scan(5_000),
            added: vec![sha256(b"new-v2")],
            retired: vec![sha256(b"old-v1")],
        };
        let encoded = super::super::storage::encode(&event).unwrap();
        let decoded: Event = serde_json::from_slice(&encoded).unwrap();
        assert!(matches!(
            decoded,
            Event::ScanUpgrade { added, retired, .. }
            if added == vec![sha256(b"new-v2")] && retired == vec![sha256(b"old-v1")]
        ));
    }
}
