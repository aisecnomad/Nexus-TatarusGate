use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::{Clock, DataZone, Sha256Digest, TaintFlags, TaintView, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inspection::{
    ComplianceList, DetectorPin, FastPathInput, InspectionAction, SpotlightBlock, SpotlightingMode,
    WindowConfig, screen_fast_path, spotlight_block,
};
use zeroize::Zeroizing;

use crate::promotion::PROMOTED_ZONE;
use crate::{
    Action, Enforcement, EntryKey, ErasureCheck, Error, Insert, MAX_DERIVED_FROM, MAX_ENTRY_BYTES,
    MAX_SEARCH_ENTRIES, Owner, PartitionTrust, PersonalPromotion, PromotionCommit, Provenance,
    Record, SCRATCHPAD_LIFETIME, Session, Source, Store, Unavailable, lineage_valid,
};

/// Trusted configuration from the policy and routing plane.
pub struct GuardConfig<'a> {
    /// Approved detector bundle and thresholds.
    pub detector: &'a DetectorPin,
    /// Approved policy fingerprint for the scan.
    pub policy_digest: Sha256Digest,
    /// Curated entry retention, chosen by policy for this route.
    pub curated_lifetime: Duration,
    /// Fresh restricted-list configuration, where required by policy.
    pub compliance_list: Option<&'a ComplianceList>,
}

/// A Zone-labelled entry after integrity, policy, screening and taint checks.
pub struct ReadEntry {
    /// Exact key whose content passed the checks.
    pub key: EntryKey,
    /// Trust label assigned by the guard.
    pub zone: DataZone,
    /// Text for the caller, with a spotlight marker for Zone 3.
    pub text: Zeroizing<String>,
}

// The authority and later search hits may take time. Keep validity bounds
// inside the guard until the last await before releasing any text.
struct PendingEntry {
    entry: ReadEntry,
    checked_at: UnixMillis,
    expires_at: UnixMillis,
}

impl PendingEntry {
    fn release(self, now: UnixMillis) -> Option<ReadEntry> {
        (self.checked_at <= now && now < self.expires_at).then_some(self.entry)
    }
}

/// Verified subset of a bounded search result.
pub struct ReadResult {
    /// Entries eligible to be released to this caller.
    pub entries: Vec<ReadEntry>,
    /// Least trusted zone of any released entry. Empty results have no label.
    pub zone: Option<DataZone>,
}

/// Applies the memory policy at the storage boundary.
pub struct Guard<'a, S, E, J> {
    store: &'a S,
    enforcement: &'a E,
    erasure: &'a J,
    clock: &'a dyn Clock,
    config: GuardConfig<'a>,
}

impl<'a, S: Store, E: Enforcement, J: ErasureCheck> Guard<'a, S, E, J> {
    /// Builds a guard around a trusted byte-preserving store, its policy
    /// ports and the erasure journal consulted before any release. There
    /// is no guard without an erasure check: a record derived from an
    /// erased origin must be hidden even when its own key was never
    /// tombstoned, and an unavailable journal fails closed.
    #[must_use]
    pub fn new(
        store: &'a S,
        enforcement: &'a E,
        erasure: &'a J,
        clock: &'a dyn Clock,
        config: GuardConfig<'a>,
    ) -> Self {
        Self {
            store,
            enforcement,
            erasure,
            clock,
            config,
        }
    }

    /// Screens and inserts a text write. Retrying the same operation returns
    /// its original metadata without extending retention.
    ///
    /// # Errors
    /// Refuses writes outside the caller's scope, policy or trust partition,
    /// sensitive or unreviewed text, ID reuse for a different operation, and
    /// dependency errors.
    pub async fn write(
        &self,
        session: &Session<'_>,
        key: EntryKey,
        source: Source,
        text: &str,
    ) -> Result<Provenance, Error> {
        self.write_derived(session, key, source, text, &[]).await
    }

    /// Screens and inserts a text write derived from existing entries,
    /// recording the transitive lineage closure in the sealed provenance.
    /// Every origin must be in scope, readable under policy, present and
    /// not covered by an active tombstone; the closure is bounded by
    /// [`MAX_DERIVED_FROM`], so an erased origin hides this record on
    /// every later read and search, in any partition of the same store.
    ///
    /// # Errors
    /// As [`Guard::write`], plus refusal for a missing, inaccessible,
    /// tombstoned, self-referential, cross-tenant or cross-store origin
    /// and for lineage that exceeds the bound once expanded.
    pub async fn write_derived(
        &self,
        session: &Session<'_>,
        key: EntryKey,
        source: Source,
        text: &str,
        derived_from: &[EntryKey],
    ) -> Result<Provenance, Error> {
        if !in_scope(session, &key)
            || (session.sensitive_route && !session.sensitive_memory_enabled)
            || !self.enforcement.permits(session, &key, Action::Write)?
        {
            return Err(Error::Denied);
        }
        let (zone, lifetime) = match key.partition.trust {
            PartitionTrust::Curated => {
                if matches!(key.partition.owner, Owner::Team(_))
                    || session.taint.effective().is_tainted()
                    || source.zone == DataZone::Zone3
                {
                    return Err(Error::Denied);
                }
                (DataZone::Zone2, self.config.curated_lifetime)
            }
            PartitionTrust::Scratchpad => (DataZone::Zone3, SCRATCHPAD_LIFETIME),
        };
        let screened = self.screen(session, zone, text)?;
        if zone == DataZone::Zone2 && screened.is_tainted() {
            return Err(Error::Denied);
        }
        let derived_from = self.lineage(session, &key, derived_from).await?;
        if self.erasure.blocks(&key, &derived_from).await? {
            return Err(Error::Denied);
        }

        let written_at = self.clock.now();
        let expires_at = written_at.plus(lifetime);
        if expires_at <= written_at {
            return Err(Error::Denied);
        }
        let record = Record {
            provenance: Provenance {
                key,
                writer: session.subject.clone(),
                actor: session.actor.clone(),
                tree: session.tree.clone(),
                source,
                written_at,
                expires_at,
                zone,
                digest: sha256(text.as_bytes()),
                promotion: None,
                derived_from,
            },
            text: Zeroizing::new(text.to_owned()),
        };
        // Freeze the exact bytes before checking the authoritative tree.
        let flags = self.write_taint(session).await?;
        if (zone == DataZone::Zone2 && flags.is_tainted())
            || !provenance_current(&record.provenance, self.clock.now())
        {
            return Err(Error::Denied);
        }
        let inserted = self.store.insert(&record).await?;
        self.finish_insert(inserted, record.provenance)
    }

    /// Promotes exact personal scratchpad bytes after the owning user's signed
    /// approval. The confirmation and the storage commit bind the same revision.
    ///
    /// # Errors
    /// Refuses a different owner, stale approval, changed source revision,
    /// unsafe content, or a store that cannot enforce the atomic commit.
    pub async fn promote_personal(
        &self,
        session: &Session<'_>,
        request: PersonalPromotion<'_>,
    ) -> Result<Provenance, Error> {
        if !matches!(request.source.partition.owner, Owner::Personal(_)) {
            return Err(Error::Denied);
        }
        self.promote(session, request).await
    }

    /// Promote a proposed team entry after an independent member of its
    /// owning group approved the exact revision through a group hold.
    /// The encrypted approval record is committed with the curated bytes.
    ///
    /// # Errors
    /// Refuses a different group, missing membership, self review, wrong
    /// hold, stale authorization, unsafe content or an unconfirmed commit.
    pub async fn promote_team(
        &self,
        session: &Session<'_>,
        request: crate::PromotionRequest<'_>,
    ) -> Result<Provenance, Error> {
        if !matches!(request.source.partition.owner, Owner::Team(_)) {
            return Err(Error::Denied);
        }
        self.promote(session, request).await
    }

    async fn promote(
        &self,
        session: &Session<'_>,
        mut request: crate::PromotionRequest<'_>,
    ) -> Result<Provenance, Error> {
        if request.source.partition.trust != PartitionTrust::Scratchpad
            || request.destination.partition.trust != PartitionTrust::Curated
            || request.destination.partition.owner != request.source.partition.owner
            || request.destination.partition.store != request.source.partition.store
            || !in_scope(session, request.source)
            || !in_scope(session, request.destination)
            || !matches!(session.taint, TaintView::Known(_))
            || (session.sensitive_route && !session.sensitive_memory_enabled)
            || !self
                .enforcement
                .permits(session, request.source, Action::Read)?
            || !self
                .enforcement
                .permits(session, request.destination, Action::Write)?
        {
            return Err(Error::Denied);
        }
        let source = self.store.get(request.source).await?.ok_or(Error::Hidden)?;
        if &source.provenance.key != request.source || source.provenance.zone != DataZone::Zone3 {
            return Err(Error::Hidden);
        }
        if self
            .screen(session, PROMOTED_ZONE, &source.text)?
            .is_tainted()
        {
            return Err(Error::Screened);
        }
        let now = self.clock.now();
        if !provenance_current(&source.provenance, now) {
            return Err(Error::Hidden);
        }
        if self
            .erasure
            .blocks(request.source, &source.provenance.derived_from)
            .await?
        {
            return Err(Error::Hidden);
        }
        let mut derived_from = source.provenance.derived_from.clone();
        derived_from.push(request.source.clone());
        derived_from.sort();
        derived_from.dedup();
        if !lineage_valid(request.destination, &derived_from) {
            return Err(Error::Denied);
        }
        if self
            .erasure
            .blocks(request.destination, &derived_from)
            .await?
        {
            return Err(Error::Denied);
        }
        let promotion = request.verify(session, &source, now)?;
        let expires_at = now.plus(self.config.curated_lifetime);
        if expires_at <= now {
            return Err(Error::Denied);
        }
        let destination = Record {
            provenance: Provenance {
                key: request.destination.clone(),
                writer: session.subject.clone(),
                actor: session.actor.clone(),
                tree: session.tree.clone(),
                source: Source {
                    zone: PROMOTED_ZONE,
                    ..source.provenance.source.clone()
                },
                written_at: now,
                expires_at,
                zone: PROMOTED_ZONE,
                digest: source.provenance.digest,
                promotion: Some(promotion),
                derived_from,
            },
            text: source.text,
        };
        // Only an exact reviewed promotion can move known tainted
        // scratchpad text to Zone 2. Unknown authority still denies.
        self.write_taint(session).await?;
        let valid_until = request.subject.expires_at.min(source.provenance.expires_at);
        let inserted = self
            .store
            .promote(PromotionCommit {
                source: &source.provenance,
                destination: &destination,
                valid_until,
            })
            .await?;
        self.finish_insert(inserted, destination.provenance)
    }

    /// Expands direct origins to their transitive closure. An origin the
    /// caller cannot read, that is absent, or whose own lineage is
    /// malformed cannot establish derivation, so the write is refused
    /// rather than recorded with partial lineage an erasure would miss.
    async fn lineage(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
        direct: &[EntryKey],
    ) -> Result<Vec<EntryKey>, Error> {
        if direct.len() > MAX_DERIVED_FROM {
            return Err(Error::Limit);
        }
        let mut closure = BTreeSet::new();
        for origin in direct {
            if origin == key
                || origin.partition.tenant != key.partition.tenant
                || origin.partition.store != key.partition.store
                || !in_scope(session, origin)
                || !self.enforcement.permits(session, origin, Action::Read)?
            {
                return Err(Error::Denied);
            }
            if self.erasure.blocks(origin, &[]).await? {
                return Err(Error::Denied);
            }
            let record = self.store.get(origin).await?.ok_or(Error::Denied)?;
            if &record.provenance.key != origin
                || !lineage_valid(origin, &record.provenance.derived_from)
                || !provenance_current(&record.provenance, self.clock.now())
                // A curated copy of scratchpad content is a promotion and
                // needs its signed approval; derivation must not bypass it.
                || (key.partition.trust == PartitionTrust::Curated
                    && (origin.partition.trust == PartitionTrust::Scratchpad
                        || record.provenance.zone == DataZone::Zone3))
            {
                return Err(Error::Denied);
            }
            if self
                .erasure
                .blocks(origin, &record.provenance.derived_from)
                .await?
            {
                return Err(Error::Denied);
            }
            closure.insert(origin.clone());
            closure.extend(record.provenance.derived_from.iter().cloned());
            if closure.len() > MAX_DERIVED_FROM {
                return Err(Error::Limit);
            }
        }
        let closure: Vec<_> = closure.into_iter().collect();
        if !lineage_valid(key, &closure) {
            return Err(Error::Denied);
        }
        Ok(closure)
    }

    // Every partition must respect live barriers and the sensitive-data
    // opt-in, even if the session snapshot predates a sensitive read.
    async fn write_taint(&self, session: &Session<'_>) -> Result<TaintFlags, Error> {
        let TaintView::Known(live) = self.enforcement.current_taint(session).await? else {
            return Err(Error::Denied);
        };
        let flags = match session.taint {
            TaintView::Known(floor) => live.join(floor),
            TaintView::Unknown | TaintView::Assumed => live,
        };
        if flags.sensitive_data && !session.sensitive_memory_enabled {
            return Err(Error::Denied);
        }
        Ok(flags)
    }

    fn finish_insert(&self, inserted: Insert, provenance: Provenance) -> Result<Provenance, Error> {
        match inserted {
            Insert::Written => Ok(provenance),
            Insert::Existing(original) => {
                if !original.same_operation(&provenance)
                    || !provenance_current(&original, self.clock.now())
                {
                    return Err(Error::Conflict);
                }
                Ok(*original)
            }
        }
    }

    /// Loads and re-screens a single record before exposing its content.
    ///
    /// # Errors
    /// Refuses unavailable, inaccessible, expired, altered or unsafe
    /// records. An unavailable taint sink prevents any Zone 3 response.
    pub async fn read(&self, session: &Session<'_>, key: &EntryKey) -> Result<ReadEntry, Error> {
        self.pending_read(session, key)
            .await?
            .release(self.clock.now())
            .ok_or(Error::Hidden)
    }

    async fn pending_read(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
    ) -> Result<PendingEntry, Error> {
        if !in_scope(session, key) || !self.enforcement.permits(session, key, Action::Read)? {
            return Err(Error::Hidden);
        }
        self.enforcement
            .mediate_read(session, key, self.screen_read(session, key))
            .await
    }

    async fn screen_read(
        &self,
        session: &Session<'_>,
        key: &EntryKey,
    ) -> Result<(PendingEntry, TaintFlags), Error> {
        let record = self.store.get(key).await?.ok_or(Error::Hidden)?;
        let provenance = &record.provenance;
        let checked_at = self.clock.now();
        if &provenance.key != key
            || !lineage_valid(key, &provenance.derived_from)
            || !provenance_current(provenance, checked_at)
            || record.text.len() > MAX_ENTRY_BYTES
            || sha256(record.text.as_bytes()) != provenance.digest
            || (session.automatic_read
                && provenance.source.agent_output
                && &provenance.tree == session.tree)
        {
            return Err(Error::Hidden);
        }
        // Erasure is checked against the record and its whole recorded
        // lineage before screening releases anything; an unavailable
        // journal propagates as Unavailable, never as a release.
        if self.erasure.blocks(key, &provenance.derived_from).await? {
            return Err(Error::Hidden);
        }
        let base_zone = match key.partition.trust {
            PartitionTrust::Scratchpad => DataZone::Zone3,
            PartitionTrust::Curated => match &key.partition.owner {
                Owner::Personal(_) if &provenance.writer != session.subject => DataZone::Zone3,
                Owner::Team(_) if provenance.promotion.is_none() => return Err(Error::Hidden),
                Owner::Personal(_) | Owner::Team(_) => DataZone::Zone2,
            },
        };
        let base_zone = base_zone
            .combine(provenance.zone)
            .combine(provenance.source.zone);
        let mut delta = self.screen(session, base_zone, &record.text)?;
        let zone = if delta.is_tainted() {
            DataZone::Zone3
        } else {
            base_zone
        };
        let text = if zone == DataZone::Zone3 {
            delta.untrusted_content = true;
            Zeroizing::new(
                spotlight_block(
                    session.spotlight,
                    SpotlightingMode::Delimiting,
                    &SpotlightBlock {
                        zone,
                        first_turn: session.turn,
                        block_id: key.id.as_str(),
                        is_provider_signed_reasoning: false,
                        mark_zone2: false,
                    },
                    &record.text,
                )
                .content,
            )
        } else {
            record.text
        };
        Ok((
            PendingEntry {
                entry: ReadEntry {
                    key: key.clone(),
                    zone,
                    text,
                },
                checked_at,
                expires_at: provenance.expires_at,
            },
            delta,
        ))
    }

    /// Applies the same check to each distinct candidate in a search result.
    /// Unverifiable chunks are dropped before calculating the aggregate zone.
    ///
    /// # Errors
    /// Rejects an oversized response or fails closed if a required dependency
    /// is unavailable.
    pub async fn read_search(
        &self,
        session: &Session<'_>,
        keys: &[EntryKey],
    ) -> Result<ReadResult, Error> {
        if keys.len() > MAX_SEARCH_ENTRIES {
            return Err(Error::Limit);
        }
        let mut seen = BTreeSet::new();
        let mut pending = Vec::new();
        for key in keys.iter().filter(|key| seen.insert(*key)) {
            match self.pending_read(session, key).await {
                Ok(entry) => pending.push(entry),
                Err(Error::Hidden | Error::Screened | Error::Limit) => {}
                Err(error @ (Error::Denied | Error::Conflict | Error::Unavailable(_))) => {
                    return Err(error);
                }
            }
        }
        let now = self.clock.now();
        let entries: Vec<_> = pending
            .into_iter()
            .filter_map(|entry| entry.release(now))
            .collect();
        let zone = entries.iter().map(|entry| entry.zone).max();
        Ok(ReadResult { entries, zone })
    }

    fn screen(
        &self,
        session: &Session<'_>,
        zone: DataZone,
        text: &str,
    ) -> Result<TaintFlags, Error> {
        if text.is_empty() || text.len() > MAX_ENTRY_BYTES {
            return Err(Error::Limit);
        }
        let screened = screen_fast_path(
            self.clock,
            self.config.detector,
            WindowConfig::default(),
            self.config.compliance_list,
            None,
            &FastPathInput {
                tenant: session.tenant.as_str(),
                policy_bundle_digest: self.config.policy_digest,
                zone,
                is_pinned_system_prompt: false,
                content: text,
            },
        )
        .map_err(|_| Unavailable)?;
        if screened.action >= InspectionAction::RequireApproval
            || screened.has_uncertain_score
            || screened.taint_delta.sensitive_data
        {
            return Err(Error::Screened);
        }
        Ok(screened.taint_delta)
    }
}

fn in_scope(session: &Session<'_>, key: &EntryKey) -> bool {
    session.route.covers(&key.partition.store)
        && &key.partition.tenant == session.tenant
        && &key.partition.domain == session.domain
        && match &key.partition.owner {
            Owner::Personal(owner) => session.subject.as_user() == Some(owner),
            Owner::Team(owner) => session.groups.contains(owner),
        }
}

/// The single validity predicate shared by the guard and the raw store, so
/// the two layers cannot drift: a record is current only inside
/// `[written_at, expires_at)`, and a scratchpad record never outlives
/// [`SCRATCHPAD_LIFETIME`] from its write.
pub(crate) fn provenance_current(provenance: &Provenance, now: UnixMillis) -> bool {
    provenance.written_at <= now
        && now < provenance.expires_at
        && (provenance.key.partition.trust == PartitionTrust::Curated
            || provenance.expires_at <= provenance.written_at.plus(SCRATCHPAD_LIFETIME))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::provenance_current;
    use crate::{EntryKey, Owner, Partition, PartitionTrust, Provenance, Source};
    use std::time::Duration;
    use tatarus_core::{
        BackendName, DataZone, Namespace, OperationId, SpiffeId, Subject, ToolName, Txn,
        UnixMillis, UserHandle,
    };
    use tatarus_crypto::sha256;

    fn provenance(
        trust: PartitionTrust,
        written_at: UnixMillis,
        expires_at: UnixMillis,
    ) -> Provenance {
        Provenance {
            key: EntryKey {
                partition: Partition {
                    tenant: Namespace::parse("finance").unwrap(),
                    domain: BackendName::parse("eu-internal").unwrap(),
                    store: BackendName::parse("memory").unwrap(),
                    owner: Owner::Personal(UserHandle::from_bytes([7; 8])),
                    trust,
                },
                id: OperationId::from_random([1; 16]),
            },
            writer: Subject::User(UserHandle::from_bytes([7; 8])),
            actor: SpiffeId::parse("spiffe://example.org/ns/finance/sa/agent").unwrap(),
            tree: Txn::from_random([2; 16]),
            source: Source {
                tool: ToolName::parse("remember").unwrap(),
                model: None,
                zone: DataZone::Zone2,
                agent_output: false,
            },
            written_at,
            expires_at,
            zone: DataZone::Zone2,
            digest: sha256(b"text"),
            promotion: None,
            derived_from: Vec::new(),
        }
    }

    #[test]
    fn expiry_boundary_is_exclusive() {
        let written = UnixMillis::from_secs(1_000);
        let expires = UnixMillis::from_secs(2_000);
        let record = provenance(PartitionTrust::Curated, written, expires);
        assert!(provenance_current(&record, written));
        assert!(provenance_current(&record, UnixMillis::from_secs(1_999)));
        // expires_at == now is already hidden, at both layers.
        assert!(!provenance_current(&record, expires));
        assert!(!provenance_current(&record, UnixMillis::from_secs(2_001)));
    }

    #[test]
    fn not_yet_valid_record_is_not_current() {
        let record = provenance(
            PartitionTrust::Curated,
            UnixMillis::from_secs(2_000),
            UnixMillis::from_secs(3_000),
        );
        assert!(!provenance_current(&record, UnixMillis::from_secs(1_999)));
    }

    #[test]
    fn overlong_scratchpad_record_is_never_current() {
        let written = UnixMillis::from_secs(1_000);
        let overlong = provenance(
            PartitionTrust::Scratchpad,
            written,
            written.plus(crate::SCRATCHPAD_LIFETIME + Duration::from_secs(1)),
        );
        assert!(!provenance_current(&overlong, written));
        let at_cap = provenance(
            PartitionTrust::Scratchpad,
            written,
            written.plus(crate::SCRATCHPAD_LIFETIME),
        );
        assert!(provenance_current(&at_cap, written));
        // The cap is a scratchpad rule; curated retention is policy-chosen.
        let curated = provenance(
            PartitionTrust::Curated,
            written,
            written.plus(crate::SCRATCHPAD_LIFETIME + Duration::from_secs(1)),
        );
        assert!(provenance_current(&curated, written));
    }
}
