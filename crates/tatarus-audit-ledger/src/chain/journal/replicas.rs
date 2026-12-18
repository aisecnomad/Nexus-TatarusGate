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
    compatible: BTreeSet<Sha256Digest>,
}

fn collect_attributions<T>(records: &[Attested<T>], out: &mut ObservedSet) {
    for record in records {
        let v2 = attribution_v2(record);
        out.v2.insert(v2);
        out.compatible.insert(v2);
        out.compatible.insert(attribution_v1_legacy(record));
        out.compatible.insert(attribution_v1_five_field(record));
    }
}

fn observations(records: &VerifiedRecords) -> ObservedSet {
    let mut out = ObservedSet {
        v2: BTreeSet::new(),
        compatible: BTreeSet::new(),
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
        if !self.seen.is_subset(&observed.compatible)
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
        let added = observed
            .v2
            .difference(&self.history.seen)
            .copied()
            .collect();
        let event = Event::Scan(scan, added);
        let encoded = super::storage::encode(&event)?;
        let Event::Scan(scan, added) = event else {
            return Err(Error::Encoding);
        };
        self.persist(&encoded)?;
        self.history.record(scan, added);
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
