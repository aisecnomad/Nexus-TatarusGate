//! Read all configured Receipt WAL replicas for reconciliation (RMP-035/036).
//!
//! A write quorum can miss the only copy of an interrupted write. An audit
//! therefore needs every replica, and verifies even duplicate copies before
//! grouping by digest. Each replica has its own inclusive high-water mark.
//! Appends beyond it are left for the next scan. This is not a distributed
//! snapshot or a proof that a compromised replica reported its whole log.

mod checkpoint;
use checkpoint::Prefix;
pub use checkpoint::ReplicaCheckpoint;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_trust::TrustRoots;
use tokio::time::Instant;

use crate::reconcile::VerifiedRecords;
use crate::store::{MAX_PAGE_BYTES, MAX_PAGE_RECORDS, encode_entry};
use crate::wire::{HealthReport, ReadResponse};
use crate::{
    Finding, MtlsTransport, ReceiptSummary, Replication, TransportError, UnverifiedRecord,
    VerifiedRecord, WalAccess, WalProfile,
};

/// Conservative allocation charge for encoded retained records and their typed copies.
pub const SCAN_ALLOCATION_FACTOR: usize = 16;
/// Headroom for the bounded wire page, parsing, prefix encoding and verification.
pub const SCAN_FIXED_BYTES: usize = 16 * 1024 * 1024;
const COPY_INDEX_BYTES: usize = 512;

/// A failed scan never returns a partial union. Retry the whole read.
#[derive(Debug, thiserror::Error)]
pub enum UnionError {
    /// The reader could not obtain an authenticated response.
    #[error("could not read Receipt WAL replica {replica}: {source}")]
    Transport {
        /// Expected server SVID.
        replica: SpiffeId,
        /// Transport failure or replica refusal.
        source: TransportError,
    },
    /// Positions, the cursor, writer attribution, an envelope or the size of a copy were
    /// inconsistent.
    #[error("inconsistent Receipt WAL page from {0}")]
    Inconsistent(SpiffeId),
    /// The replica did not apply the exact signed access document required by the auditor.
    #[error(
        "replica {replica} applies another access document (version {actual}) than the one given (version {expected})"
    )]
    Access {
        /// Authenticated replica identity.
        replica: SpiffeId,
        /// Reported document version. The digest can differ even when versions agree.
        actual: u64,
        /// Required document version.
        expected: u64,
    },
    /// The checkpoint document, signing authority or replica membership is invalid.
    #[error("invalid Receipt WAL audit checkpoint")]
    Checkpoint,
    /// A previously witnessed log prefix was truncated or rewritten.
    #[error("Receipt WAL history changed at {0}")]
    History(SpiffeId),
    /// The scan budgets cover every copy before verification and deduplication.
    #[error("Receipt WAL scan exceeds its record budget, byte budget or retained-byte budget")]
    Limit,
    /// One absolute deadline bounds the entire scan.
    #[error("Receipt WAL scan deadline elapsed")]
    Deadline,
}

/// An audit of every configured log through its own reported head.
/// Inspect recovery and conflict counters as well as the findings.
#[derive(Debug)]
pub struct ReplicaUnion {
    prefixes: BTreeMap<SpiffeId, Prefix>,
    /// Authenticated per-replica head positions and health counters.
    heads: BTreeMap<SpiffeId, HealthReport>,
    /// Distinct statements whose signatures, chains and writer grants passed.
    records: VerifiedRecords,
    /// The replicas whose copy of a record in `records` verified, by the record's digest.
    holders: BTreeMap<Sha256Digest, BTreeSet<SpiffeId>>,
    /// Invalid copies and ungranted writes. Never join these to an operation.
    unverified: Vec<UnverifiedRecord>,
    retained_bytes: usize,
}

impl ReplicaUnion {
    /// Conservative accounted bytes for the complete scan, including copy indexes.
    /// This is a planning reservation, not a measurement of process RSS.
    #[must_use]
    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    /// Inclusive scan heads, including the recovery counters for every server.
    #[must_use]
    pub fn heads(&self) -> &BTreeMap<SpiffeId, HealthReport> {
        &self.heads
    }

    /// Distinct verified and granted statements in the union.
    #[must_use]
    pub fn records(&self) -> &VerifiedRecords {
        &self.records
    }

    /// The replicas whose copy of a record in [`Self::records`] verified. A write that was
    /// interrupted or refused can leave a record on fewer replicas than the write quorum.
    #[must_use]
    pub fn holders(&self, digest: &Sha256Digest) -> Option<&BTreeSet<SpiffeId>> {
        self.holders.get(digest)
    }

    /// Rejected evidence kept separate from verified statements.
    #[must_use]
    pub fn unverified(&self) -> &[UnverifiedRecord] {
        &self.unverified
    }

    /// Reconcile both the verified union and all rejected evidence.
    #[must_use]
    pub fn reconcile(&self, receipts: &ReceiptSummary, now: UnixMillis) -> Vec<Finding> {
        self.records.reconcile(receipts, &self.unverified, now)
    }
}

/// Audit configuration from the trusted deployment, independent of returned pages.
pub struct UnionReader<'a> {
    profile: WalProfile,
    replication: Replication,
    roots: &'a TrustRoots,
    grants: &'a WalAccess,
    required_access: Option<(u64, Sha256Digest)>,
    max_copies: u64,
    max_bytes: u64,
    max_retained_bytes: Option<usize>,
}

impl<'a> UnionReader<'a> {
    /// Choose a finite memory and verification budget, counting every replica copy.
    /// A copy is at most [`MAX_ENTRY_BYTES`](crate::store::MAX_ENTRY_BYTES), the most a
    /// replica stores.
    #[must_use]
    pub fn new(
        replication: Replication,
        roots: &'a TrustRoots,
        grants: &'a WalAccess,
        max_copies: u64,
    ) -> Self {
        Self {
            replication,
            roots,
            grants,
            required_access: None,
            max_copies,
            max_bytes: u64::MAX,
            max_retained_bytes: None,
            profile: WalProfile::PRODUCTION,
        }
    }

    /// Bound the total canonical storage bytes across all pages and replicas.
    /// The limit includes each copy's envelope and node chain, even for a
    /// duplicate or invalid record. It is independent of the per-page limit.
    /// This bounds input volume, not the heap footprint of decoded objects.
    #[must_use]
    pub const fn with_byte_limit(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Bound retained encoded data and copy indexes before inserting each record.
    /// The accounting includes actual replica identity lengths, all replica copies,
    /// a conservative allocation multiplier and fixed wire/verification headroom.
    /// It does not replace `max_copies` or the absolute scan deadline.
    #[must_use]
    pub fn with_retained_byte_budget(mut self, bytes: usize) -> Self {
        self.max_retained_bytes = Some(bytes);
        self
    }

    fn charge(&self, used: &mut usize, bytes: usize) -> Result<(), UnionError> {
        *used = used.checked_add(bytes).ok_or(UnionError::Limit)?;
        if self.max_retained_bytes.is_some_and(|limit| *used > limit) {
            return Err(UnionError::Limit);
        }
        Ok(())
    }

    /// Pin this reader to an independent custody profile for the complete scan.
    #[must_use]
    pub fn with_profile(mut self, profile: WalProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Require the deployment's signed access document on every replica before
    /// fetching records, and confirm it again after the last page. Both checks
    /// share the original scan deadline. The inclusive scan heads stay fixed.
    #[must_use]
    pub fn require_access_document(mut self, version: u64, digest: Sha256Digest) -> Self {
        self.required_access = Some((version, digest));
        self
    }

    fn check_access(&self, head: &HealthReport) -> Result<(), UnionError> {
        if let Some((expected, digest)) = self.required_access
            && (head.access_version, head.access_digest) != (expected, digest)
        {
            return Err(UnionError::Access {
                replica: head.replica.clone(),
                actual: head.access_version,
                expected,
            });
        }
        Ok(())
    }

    /// Read every configured replica over mTLS and verify each copy at `as_of`.
    /// The reader checks grants independently of the replica. A record with a
    /// bad signature or chain is reported even if another copy is valid.
    ///
    /// # Errors
    /// Returns [`UnionError`] on outage, timeout, malformed pagination,
    /// unparseable evidence, conflicting attribution or budget exhaustion.
    pub async fn read(
        &self,
        transport: &MtlsTransport,
        as_of: UnixMillis,
        deadline: Instant,
    ) -> Result<ReplicaUnion, UnionError> {
        self.scan(transport, as_of, deadline, None).await
    }

    /// Read every replica and require each prefix witnessed by the signed
    /// checkpoint to be unchanged. New appends are permitted. On failure,
    /// retain the previous checkpoint and retry only after investigation.
    ///
    /// # Errors
    /// In addition to [`Self::read`] errors, refuses membership changes and
    /// a truncation or rewrite on any one replica.
    pub async fn read_after(
        &self,
        transport: &MtlsTransport,
        as_of: UnixMillis,
        deadline: Instant,
        checkpoint: &ReplicaCheckpoint,
    ) -> Result<ReplicaUnion, UnionError> {
        self.scan(transport, as_of, deadline, Some(checkpoint))
            .await
    }

    async fn scan(
        &self,
        transport: &MtlsTransport,
        as_of: UnixMillis,
        deadline: Instant,
        checkpoint: Option<&ReplicaCheckpoint>,
    ) -> Result<ReplicaUnion, UnionError> {
        let mut retained_bytes = 0;
        self.charge(&mut retained_bytes, SCAN_FIXED_BYTES)?;
        let mut heads = BTreeMap::new();
        let mut remaining = self.max_copies;
        let mut bytes_left = self.max_bytes;
        for replica in self.replication.replicas() {
            check_time(deadline)?;
            let head = transport
                .health(replica, deadline)
                .await
                .map_err(|source| UnionError::Transport {
                    replica: replica.identity.clone(),
                    source,
                })?;
            self.check_access(&head)?;
            remaining = remaining
                .checked_sub(head.last_position)
                .ok_or(UnionError::Limit)?;
            // A holder set owns the replica's SPIFFE string for each copy. The
            // fixed charge also covers digest sets/maps, including dedup bookkeeping.
            let index_bytes = COPY_INDEX_BYTES
                .checked_add(replica.identity.as_str().len())
                .and_then(|each| usize::try_from(head.last_position).ok()?.checked_mul(each))
                .ok_or(UnionError::Limit)?;
            self.charge(&mut retained_bytes, index_bytes)?;
            heads.insert(replica.identity.clone(), head);
        }

        if checkpoint.is_some_and(|c| !c.0.keys().eq(heads.keys())) {
            return Err(UnionError::Checkpoint);
        }
        let mut prefixes = BTreeMap::new();
        let mut verified: BTreeMap<Sha256Digest, VerifiedRecord> = BTreeMap::new();
        let mut holders: BTreeMap<Sha256Digest, BTreeSet<SpiffeId>> = BTreeMap::new();
        let mut invalid = BTreeMap::new();
        let mut charged_sizes: BTreeMap<Sha256Digest, usize> = BTreeMap::new();
        for replica in self.replication.replicas() {
            let inconsistent = || UnionError::Inconsistent(replica.identity.clone());
            let head = heads
                .get(&replica.identity)
                .ok_or_else(inconsistent)?
                .last_position;
            let prior = checkpoint.and_then(|c| c.0.get(&replica.identity));
            if prior.is_some_and(|p| p.position > head) {
                return Err(UnionError::History(replica.identity.clone()));
            }
            let mut prefix = Prefix::new(&replica.identity, self.profile);
            prefix.check(prior, &replica.identity)?;
            let mut after = 0;
            let mut observed_last = head;
            let mut seen = BTreeSet::new();
            while after < head {
                check_time(deadline)?;
                let limit = usize::try_from(head.saturating_sub(after))
                    .unwrap_or(usize::MAX)
                    .min(MAX_PAGE_RECORDS);
                let page = transport
                    .read_page(replica, after, limit, deadline)
                    .await
                    .map_err(|source| UnionError::Transport {
                        replica: replica.identity.clone(),
                        source,
                    })?;
                if page.last_position < observed_last || !contiguous(&page, after, head, limit) {
                    return Err(inconsistent());
                }
                observed_last = page.last_position;
                let mut remaining_bytes = MAX_PAGE_BYTES;
                for wire in page.records {
                    check_time(deadline)?;
                    // A replica stores no larger entry, so it has none to serve. The
                    // record's signature does not cover its chain, and a chain with a
                    // surplus signature verifies, so a replica could pad each copy.
                    let size = encode_entry(&wire.envelope, &wire.node_chain)
                        .map_err(|_| inconsistent())?
                        .len();
                    remaining_bytes = remaining_bytes.checked_sub(size).ok_or_else(inconsistent)?;
                    let cost = u64::try_from(size).map_err(|_| UnionError::Limit)?;
                    bytes_left = bytes_left.checked_sub(cost).ok_or(UnionError::Limit)?;
                    prefix.extend(&wire)?;
                    prefix.check(prior, &replica.identity)?;
                    let record = wire.into_stored().map_err(|_| inconsistent())?.record;
                    // Charge the largest encoded copy of each digest: a later
                    // valid chain can be larger than an earlier rejected one.
                    let charged = charged_sizes
                        .get(&record.digest())
                        .copied()
                        .unwrap_or_default();
                    if size > charged {
                        let additional = size
                            .checked_sub(charged)
                            .and_then(|bytes| bytes.checked_mul(SCAN_ALLOCATION_FACTOR))
                            .ok_or(UnionError::Limit)?;
                        self.charge(&mut retained_bytes, additional)?;
                        charged_sizes.insert(record.digest(), size);
                    }
                    // An idempotent append returns the original position. A
                    // second position for that digest is never a stored retry.
                    if !seen.insert(record.digest()) {
                        return Err(inconsistent());
                    }
                    let chain = record.chain().ok_or_else(inconsistent)?;
                    match record.verify_historical_for(chain, self.roots, as_of, self.profile) {
                        Ok(copy) => {
                            let holding = holders.entry(copy.digest()).or_default();
                            holding.insert(replica.identity.clone());
                            match verified.entry(copy.digest()) {
                                Entry::Vacant(slot) => {
                                    slot.insert(copy);
                                }
                                Entry::Occupied(slot) if slot.get().writer() != copy.writer() => {
                                    return Err(inconsistent());
                                }
                                Entry::Occupied(_) => {}
                            }
                        }
                        Err(error) => {
                            invalid
                                .entry(record.digest())
                                .or_insert_with(|| UnverifiedRecord::new(&record, error));
                        }
                    }
                }
                after = page.next_after;
            }
            if self.required_access.is_some() && head != 0 {
                check_time(deadline)?;
                let last = transport
                    .health(replica, deadline)
                    .await
                    .map_err(|source| UnionError::Transport {
                        replica: replica.identity.clone(),
                        source,
                    })?;
                self.check_access(&last)?;
                let initial = heads.get_mut(&replica.identity).ok_or_else(inconsistent)?;
                if last.last_position < observed_last
                    || last.dropped_bytes_at_open != initial.dropped_bytes_at_open
                    || last.conflicts_refused < initial.conflicts_refused
                {
                    return Err(inconsistent());
                }
                initial.conflicts_refused = last.conflicts_refused;
            }
            prefixes.insert(replica.identity.clone(), prefix);
        }
        let (records, mut unverified) =
            VerifiedRecords::from_verified(verified.into_values(), self.grants);
        // A write without a grant is no verified record, whoever holds a copy.
        for ungranted in &unverified {
            holders.remove(&ungranted.digest());
        }
        unverified.extend(invalid.into_values());
        check_time(deadline)?;
        Ok(ReplicaUnion {
            prefixes,
            heads,
            records,
            holders,
            unverified,
            retained_bytes,
        })
    }
}

fn check_time(deadline: Instant) -> Result<(), UnionError> {
    if Instant::now() >= deadline {
        return Err(UnionError::Deadline);
    }
    Ok(())
}

fn contiguous(page: &ReadResponse, after: u64, head: u64, limit: usize) -> bool {
    valid_positions(
        after,
        head,
        limit,
        page.last_position,
        page.next_after,
        page.records.iter().map(|r| r.position),
    )
}

fn valid_positions(
    after: u64,
    head: u64,
    limit: usize,
    last: u64,
    next: u64,
    positions: impl ExactSizeIterator<Item = u64>,
) -> bool {
    if last < head || positions.len() == 0 || positions.len() > limit {
        return false;
    }
    let mut cursor = after;
    for position in positions {
        if cursor.checked_add(1) != Some(position) || position > head {
            return false;
        }
        cursor = position;
    }
    next == cursor
}

#[cfg(test)]
mod tests {
    use super::valid_positions;

    #[test]
    fn contiguous_prefix_through_the_initial_head_even_if_the_log_grows() {
        let check = |last, next, positions: &[u64]| {
            valid_positions(3, 6, 2, last, next, positions.iter().copied())
        };
        assert!(check(6, 5, &[4, 5]));
        assert!(check(7, 4, &[4]));
        assert!(!check(5, 5, &[4, 5]));
        assert!(!check(6, 6, &[4, 6]));
        assert!(!check(6, 5, &[4, 4]));
        assert!(!check(6, 3, &[]));
        assert!(!check(6, 3, &[4]));
        assert!(!check(6, 6, &[4, 5, 6]));
        assert!(!valid_positions(5, 6, 2, 7, 7, [6, 7].into_iter()));
    }
}
