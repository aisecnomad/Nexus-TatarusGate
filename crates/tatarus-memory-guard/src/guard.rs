//! The memory guard: write and read decision logic.
//!
//! On **write**: attach provenance, enforce partition rules, set expiry,
//! reject self-reingest, and assign the data zone. A tainted tree writes
//! only to scratchpad. Sensitive routes refuse writes by default.
//!
//! On **read**: enforce owner-scope match, check tombstones, verify digest
//! integrity, label the entry with its zone, and taint the reader if the
//! entry is Zone 3.

use tatarus_core::{DataZone, Sha256Digest, SpiffeId, Subject, TaintFlags, UnixMillis};

use crate::entry::{MemoryEntry, MemoryEntryError, Provenance};
use crate::partition::Partition;
use crate::scope::{MemoryScope, ReadGrant, check_read_access};
use crate::tombstone::Tombstone;

/// Default scratchpad TTL: 7 days in milliseconds.
pub const DEFAULT_SCRATCHPAD_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Maximum scratchpad TTL: 30 days in milliseconds.
///
/// Scratchpad entries hold unreviewed agent output and must never be
/// immortal (`None` or `u64::MAX`).
pub const MAX_SCRATCHPAD_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Minimum TTL enforced on all entries.
pub const MIN_TTL_MS: u64 = 60_000;

/// Context for a memory write decision.
#[derive(Debug, Clone)]
pub struct WriteContext {
    /// The subject performing the write.
    pub author: Subject,
    /// The delegation tree active during the write.
    pub tree_id: SpiffeId,
    /// Current taint state of the tree.
    pub tree_taint: TaintFlags,
    /// The data zone of the content that produced this entry.
    pub source_zone: DataZone,
    /// Whether the route is marked sensitive (writes refused by default).
    pub sensitive_route: bool,
    /// Whether policy explicitly opted in to memory on a sensitive route.
    pub sensitive_route_opted_in: bool,
    /// Current time.
    pub now: UnixMillis,
}

/// Context for a memory read decision.
#[derive(Debug, Clone)]
pub struct ReadContext {
    /// The subject requesting the read.
    pub reader: Subject,
    /// The reader's tenant, if any.
    pub reader_tenant: Option<String>,
    /// Grants the reader holds.
    pub grants: Vec<ReadGrant>,
    /// Current time.
    pub now: UnixMillis,
}

/// Why a write was denied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteDeny {
    /// A tainted tree tried to write to curated.
    #[error("tainted tree forced to scratchpad")]
    TaintedTreeCuratedDenied,
    /// The route is sensitive and policy did not opt in.
    #[error("sensitive route with no memory opt-in")]
    SensitiveRouteBlocked,
    /// The entry failed validation.
    #[error("entry validation: {0}")]
    EntryInvalid(#[from] MemoryEntryError),
    /// The agent tried to re-ingest its own prior output within the
    /// same delegation tree.
    #[error("self-reingest blocked: same tree wrote this digest")]
    SelfReingest,
}

/// The result of a write guard check.
#[derive(Debug, Clone)]
pub enum WriteVerdict {
    /// Write accepted. The entry is ready to persist.
    Accept {
        /// The validated entry.
        entry: MemoryEntry,
        /// The effective zone assigned to this write.
        effective_zone: DataZone,
    },
    /// Write denied.
    Deny(WriteDeny),
}

/// Why a read was denied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadDeny {
    /// The reader does not own the entry and has no grant.
    #[error("access denied: no ownership or grant")]
    AccessDenied,
    /// A tombstone blocks this entry.
    #[error("entry erased by tombstone")]
    TombstoneBlocked,
    /// The entry has expired.
    #[error("entry expired")]
    Expired,
    /// Content digest does not match, indicating tampering.
    #[error("digest mismatch: possible tampering")]
    DigestMismatch,
}

/// The result of a read guard check.
#[derive(Debug, Clone)]
pub enum ReadVerdict {
    /// Read accepted.
    Accept {
        /// The zone label the reader should apply to the content.
        zone: DataZone,
        /// Whether the content should be spotlighted (Zone 3).
        spotlight: bool,
        /// Whether reading this entry taints the reader.
        taints_reader: bool,
    },
    /// Read denied.
    Deny(ReadDeny),
}

/// Checks whether a memory write is allowed.
///
/// A tainted tree is forced to scratchpad. Sensitive routes block writes
/// unless policy opted in. The entry is validated, and the effective zone
/// is derived from the tree's taint state and the content's source zone.
#[must_use]
pub fn check_write(
    ctx: &WriteContext,
    requested_partition: Partition,
    scope: MemoryScope,
    content_digest: Sha256Digest,
    ttl_ms: Option<u64>,
    prior_write_digests: &[Sha256Digest],
) -> WriteVerdict {
    // Sensitive route check.
    if ctx.sensitive_route && !ctx.sensitive_route_opted_in {
        return WriteVerdict::Deny(WriteDeny::SensitiveRouteBlocked);
    }

    // Self-reingest: the agent must not automatically re-ingest its own
    // prior output within the same tree.
    if prior_write_digests.contains(&content_digest) {
        return WriteVerdict::Deny(WriteDeny::SelfReingest);
    }

    // A tainted tree writes only to scratchpad.
    let effective_partition = if ctx.tree_taint.is_tainted() {
        if requested_partition == Partition::Curated {
            return WriteVerdict::Deny(WriteDeny::TaintedTreeCuratedDenied);
        }
        Partition::Scratchpad
    } else {
        requested_partition
    };

    // Scratchpad entries get a default TTL if none is provided.
    let effective_ttl = match effective_partition {
        Partition::Scratchpad => Some(ttl_ms.unwrap_or(DEFAULT_SCRATCHPAD_TTL_MS)),
        Partition::Curated => ttl_ms,
    };

    // Determine the effective zone: the worst of source zone and taint
    // contribution. A tainted tree's output is at least Zone 3.
    let effective_zone = if ctx.tree_taint.untrusted_content {
        DataZone::Zone3
    } else {
        ctx.source_zone
    };

    let provenance = Provenance::new(
        ctx.author.clone(),
        ctx.tree_id.clone(),
        effective_zone,
        ctx.now,
    );

    match MemoryEntry::new(
        content_digest,
        effective_partition,
        scope,
        provenance,
        effective_ttl,
    ) {
        Ok(entry) => WriteVerdict::Accept {
            entry,
            effective_zone,
        },
        Err(e) => WriteVerdict::Deny(WriteDeny::EntryInvalid(e)),
    }
}

/// Checks whether a memory read is allowed.
///
/// Tombstones are checked first. Then owner-scope access is verified.
/// Then expiry, then digest integrity. The returned verdict carries the
/// zone label and whether the content taints the reader.
#[must_use]
pub fn check_read(
    ctx: &ReadContext,
    entry: &MemoryEntry,
    tombstones: &[Tombstone],
    stored_digest: Option<&Sha256Digest>,
) -> ReadVerdict {
    // Within the same tenant (or unscoped space), partition erasure covers
    // both owners and authors. Digest erasure covers any copy of the content.
    for ts in tombstones {
        if ts.tenant_id() != entry.scope().tenant_id() {
            continue;
        }
        let erased_subject =
            ts.subject() == entry.scope().owner() || ts.subject() == entry.provenance().author();
        if (erased_subject && ts.blocks_partition(entry.partition()))
            || ts.blocks_digest(entry.digest())
        {
            return ReadVerdict::Deny(ReadDeny::TombstoneBlocked);
        }
    }

    // Owner-scope check.
    if !check_read_access(
        &ctx.reader,
        entry.scope(),
        ctx.reader_tenant.as_deref(),
        &ctx.grants,
    ) {
        return ReadVerdict::Deny(ReadDeny::AccessDenied);
    }

    // Expiry check.
    if entry.is_expired(ctx.now) {
        return ReadVerdict::Deny(ReadDeny::Expired);
    }

    // Digest integrity check.
    if stored_digest.is_some_and(|stored| stored != entry.digest()) {
        return ReadVerdict::Deny(ReadDeny::DigestMismatch);
    }

    // Zone labelling: scratchpad is always Zone 3. Curated carries the
    // provenance zone. A different principal's entry is Zone 3.
    let zone = match entry.partition() {
        Partition::Scratchpad => DataZone::Zone3,
        Partition::Curated => {
            if entry.provenance().author() != &ctx.reader {
                DataZone::Zone3
            } else {
                entry.provenance().source_zone()
            }
        }
    };

    let spotlight = zone == DataZone::Zone3;
    let taints_reader = zone == DataZone::Zone3;

    ReadVerdict::Accept {
        zone,
        spotlight,
        taints_reader,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice() -> Subject {
        Subject::parse("usr_000000000000aa01").expect("valid")
    }

    fn bob() -> Subject {
        Subject::parse("usr_000000000000bb02").expect("valid")
    }

    fn tree() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/tree/t1").expect("valid")
    }

    fn digest_a() -> Sha256Digest {
        Sha256Digest::from_bytes([1; 32])
    }

    fn digest_b() -> Sha256Digest {
        Sha256Digest::from_bytes([2; 32])
    }

    fn clean_write_ctx() -> WriteContext {
        WriteContext {
            author: alice(),
            tree_id: tree(),
            tree_taint: TaintFlags::CLEAN,
            source_zone: DataZone::Zone2,
            sensitive_route: false,
            sensitive_route_opted_in: false,
            now: UnixMillis(100_000),
        }
    }

    fn read_ctx_alice() -> ReadContext {
        ReadContext {
            reader: alice(),
            reader_tenant: None,
            grants: vec![],
            now: UnixMillis(100_000),
        }
    }

    // --- Write tests ---

    #[test]
    fn clean_tree_curated_write_accepted() {
        let v = check_write(
            &clean_write_ctx(),
            Partition::Curated,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        assert!(matches!(
            v,
            WriteVerdict::Accept {
                effective_zone: DataZone::Zone2,
                ..
            }
        ));
    }

    #[test]
    fn tainted_tree_forced_to_scratchpad() {
        let ctx = WriteContext {
            tree_taint: TaintFlags::ALL,
            source_zone: DataZone::Zone3,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        match v {
            WriteVerdict::Accept {
                entry,
                effective_zone,
            } => {
                assert_eq!(entry.partition(), Partition::Scratchpad);
                assert_eq!(effective_zone, DataZone::Zone3);
            }
            WriteVerdict::Deny(d) => panic!("unexpected deny: {d}"),
        }
    }

    #[test]
    fn tainted_tree_curated_denied() {
        let ctx = WriteContext {
            tree_taint: TaintFlags::ALL,
            source_zone: DataZone::Zone3,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Curated,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        assert!(matches!(
            v,
            WriteVerdict::Deny(WriteDeny::TaintedTreeCuratedDenied)
        ));
    }

    #[test]
    fn sensitive_route_blocked_without_opt_in() {
        let ctx = WriteContext {
            sensitive_route: true,
            sensitive_route_opted_in: false,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Curated,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        assert!(matches!(
            v,
            WriteVerdict::Deny(WriteDeny::SensitiveRouteBlocked)
        ));
    }

    #[test]
    fn sensitive_route_allowed_with_opt_in() {
        let ctx = WriteContext {
            sensitive_route: true,
            sensitive_route_opted_in: true,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Curated,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        assert!(matches!(v, WriteVerdict::Accept { .. }));
    }

    #[test]
    fn self_reingest_blocked() {
        let v = check_write(
            &clean_write_ctx(),
            Partition::Curated,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[digest_a()],
        );
        assert!(matches!(v, WriteVerdict::Deny(WriteDeny::SelfReingest)));
    }

    #[test]
    fn scratchpad_gets_default_ttl() {
        let ctx = WriteContext {
            source_zone: DataZone::Zone3,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            digest_a(),
            None,
            &[],
        );
        match v {
            WriteVerdict::Accept { entry, .. } => {
                let expected_expiry = 100_000_i64
                    .saturating_add(i64::try_from(DEFAULT_SCRATCHPAD_TTL_MS).unwrap_or(i64::MAX));
                assert_eq!(entry.expires_at(), Some(UnixMillis(expected_expiry)));
            }
            WriteVerdict::Deny(d) => panic!("unexpected deny: {d}"),
        }
    }

    #[test]
    fn tainted_tree_output_zone3() {
        let ctx = WriteContext {
            tree_taint: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
            source_zone: DataZone::Zone2,
            ..clean_write_ctx()
        };
        let v = check_write(
            &ctx,
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            digest_a(),
            Some(3_600_000),
            &[],
        );
        assert!(matches!(
            v,
            WriteVerdict::Accept {
                effective_zone: DataZone::Zone3,
                ..
            }
        ));
    }

    // --- Read tests ---

    fn make_entry(partition: Partition, author: &Subject) -> MemoryEntry {
        let prov = Provenance::new(author.clone(), tree(), DataZone::Zone2, UnixMillis(50_000));
        MemoryEntry::new(
            digest_a(),
            partition,
            MemoryScope::user(author.clone()),
            prov,
            None,
        )
        .expect("valid")
    }

    #[test]
    fn owner_reads_own_curated_entry() {
        let entry = make_entry(Partition::Curated, &alice());
        let v = check_read(&read_ctx_alice(), &entry, &[], None);
        match v {
            ReadVerdict::Accept {
                zone,
                spotlight,
                taints_reader,
            } => {
                assert_eq!(zone, DataZone::Zone2);
                assert!(!spotlight);
                assert!(!taints_reader);
            }
            ReadVerdict::Deny(d) => panic!("unexpected deny: {d}"),
        }
    }

    #[test]
    fn scratchpad_read_is_zone3() {
        let prov = Provenance::new(alice(), tree(), DataZone::Zone3, UnixMillis(50_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            prov,
            Some(3_600_000),
        )
        .expect("valid");
        let v = check_read(&read_ctx_alice(), &entry, &[], None);
        match v {
            ReadVerdict::Accept {
                zone,
                spotlight,
                taints_reader,
            } => {
                assert_eq!(zone, DataZone::Zone3);
                assert!(spotlight);
                assert!(taints_reader);
            }
            ReadVerdict::Deny(d) => panic!("unexpected deny: {d}"),
        }
    }

    #[test]
    fn another_principals_curated_entry_is_zone3() {
        let entry = make_entry(Partition::Curated, &bob());
        let ctx = ReadContext {
            reader: alice(),
            reader_tenant: None,
            grants: vec![ReadGrant::new(alice(), bob())],
            now: UnixMillis(100_000),
        };
        let v = check_read(&ctx, &entry, &[], None);
        match v {
            ReadVerdict::Accept {
                zone,
                spotlight,
                taints_reader,
            } => {
                assert_eq!(zone, DataZone::Zone3);
                assert!(spotlight);
                assert!(taints_reader);
            }
            ReadVerdict::Deny(d) => panic!("unexpected deny: {d}"),
        }
    }

    #[test]
    fn access_denied_without_grant() {
        let entry = make_entry(Partition::Curated, &bob());
        let ctx = read_ctx_alice();
        let v = check_read(&ctx, &entry, &[], None);
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::AccessDenied)));
    }

    #[test]
    fn tombstone_blocks_read() {
        let entry = make_entry(Partition::Curated, &alice());
        let ts = Tombstone::new(
            alice(),
            vec![Partition::Curated],
            vec![],
            UnixMillis(90_000),
        );
        let v = check_read(&read_ctx_alice(), &entry, &[ts], None);
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::TombstoneBlocked)));
    }

    #[test]
    fn another_subjects_partition_tombstone_does_not_block_unrelated_owner() {
        let alice_entry = make_entry(Partition::Curated, &alice());
        let bob_partition_ts = Tombstone::new(
            bob(),
            vec![Partition::Curated, Partition::Scratchpad],
            vec![],
            UnixMillis(90_000),
        );
        let v = check_read(&read_ctx_alice(), &alice_entry, &[bob_partition_ts], None);
        assert!(matches!(
            v,
            ReadVerdict::Accept {
                zone: DataZone::Zone2,
                ..
            }
        ));
    }

    #[test]
    fn author_partition_tombstone_blocks_entry_in_another_owners_scope() {
        let prov = Provenance::new(bob(), tree(), DataZone::Zone2, UnixMillis(50_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Curated,
            MemoryScope::user(alice()),
            prov,
            None,
        )
        .expect("valid");
        let bob_partition_ts =
            Tombstone::new(bob(), vec![Partition::Curated], vec![], UnixMillis(90_000));
        let v = check_read(&read_ctx_alice(), &entry, &[bob_partition_ts], None);
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::TombstoneBlocked)));
    }

    #[test]
    fn author_partition_erasure_respects_the_entry_tenant() {
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Curated,
            MemoryScope::tenant_user(alice(), "tenant-a".to_owned()),
            Provenance::new(bob(), tree(), DataZone::Zone2, UnixMillis(50_000)),
            None,
        )
        .expect("valid");
        let ctx = ReadContext {
            reader_tenant: Some("tenant-a".to_owned()),
            ..read_ctx_alice()
        };
        let erase_author = |tenant: &str| {
            Tombstone::for_tenant(
                bob(),
                tenant.to_owned(),
                vec![Partition::Curated],
                vec![],
                UnixMillis(90_000),
            )
        };
        assert!(matches!(
            check_read(&ctx, &entry, &[erase_author("tenant-b")], None),
            ReadVerdict::Accept { .. }
        ));
        assert!(matches!(
            check_read(&ctx, &entry, &[erase_author("tenant-a")], None),
            ReadVerdict::Deny(ReadDeny::TombstoneBlocked)
        ));
    }

    #[test]
    fn owner_cross_tenant_read_is_denied_in_check_read() {
        let prov = Provenance::new(alice(), tree(), DataZone::Zone2, UnixMillis(50_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Curated,
            MemoryScope::tenant_user(alice(), "tenant-a".to_owned()),
            prov,
            None,
        )
        .expect("valid");
        let wrong_tenant_ctx = ReadContext {
            reader: alice(),
            reader_tenant: Some("tenant-b".to_owned()),
            grants: vec![],
            now: UnixMillis(100_000),
        };
        assert!(matches!(
            check_read(&wrong_tenant_ctx, &entry, &[], None),
            ReadVerdict::Deny(ReadDeny::AccessDenied)
        ));
        let right_tenant_ctx = ReadContext {
            reader_tenant: Some("tenant-a".to_owned()),
            ..wrong_tenant_ctx
        };
        assert!(matches!(
            check_read(&right_tenant_ctx, &entry, &[], None),
            ReadVerdict::Accept {
                zone: DataZone::Zone2,
                ..
            }
        ));
    }

    #[test]
    fn tombstone_by_digest_blocks_read() {
        let entry = make_entry(Partition::Curated, &alice());
        let ts = Tombstone::new(alice(), vec![], vec![digest_a()], UnixMillis(90_000));
        let v = check_read(&read_ctx_alice(), &entry, &[ts], None);
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::TombstoneBlocked)));
    }

    #[test]
    fn expired_entry_denied() {
        let prov = Provenance::new(alice(), tree(), DataZone::Zone2, UnixMillis(10_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            prov,
            Some(60_000),
        )
        .expect("valid");
        let ctx = ReadContext {
            now: UnixMillis(70_001),
            ..read_ctx_alice()
        };
        let v = check_read(&ctx, &entry, &[], None);
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::Expired)));
    }

    #[test]
    fn digest_mismatch_detected() {
        let entry = make_entry(Partition::Curated, &alice());
        let v = check_read(&read_ctx_alice(), &entry, &[], Some(&digest_b()));
        assert!(matches!(v, ReadVerdict::Deny(ReadDeny::DigestMismatch)));
    }

    #[test]
    fn digest_match_accepted() {
        let entry = make_entry(Partition::Curated, &alice());
        let v = check_read(&read_ctx_alice(), &entry, &[], Some(&digest_a()));
        assert!(matches!(
            v,
            ReadVerdict::Accept {
                zone: DataZone::Zone2,
                ..
            }
        ));
    }

    #[test]
    fn scratchpad_write_rejects_immortal_ttl() {
        let v = check_write(
            &clean_write_ctx(),
            Partition::Scratchpad,
            MemoryScope::user(alice()),
            digest_a(),
            Some(u64::MAX),
            &[],
        );
        assert!(matches!(
            v,
            WriteVerdict::Deny(WriteDeny::EntryInvalid(
                MemoryEntryError::ScratchpadTtlTooLong(u64::MAX)
            ))
        ));
    }

    #[test]
    fn tombstone_is_isolated_to_its_tenant_for_partition_and_digest() {
        let prov = Provenance::new(alice(), tree(), DataZone::Zone2, UnixMillis(100_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Curated,
            MemoryScope::tenant_user(alice(), "tenant-a".to_owned()),
            prov,
            None,
        )
        .expect("valid");
        let ctx_a = ReadContext {
            reader: alice(),
            reader_tenant: Some("tenant-a".to_owned()),
            grants: vec![],
            now: UnixMillis(200_000),
        };

        // A tombstone for tenant-b (matching both subject+partition AND digest)
        // must not affect tenant-a.
        let ts_other_tenant = Tombstone::for_tenant(
            alice(),
            "tenant-b".to_owned(),
            vec![Partition::Curated],
            vec![digest_a()],
            UnixMillis(150_000),
        );
        assert!(matches!(
            check_read(&ctx_a, &entry, &[ts_other_tenant], None),
            ReadVerdict::Accept { .. }
        ));

        // An unscoped tombstone must not match a tenant-scoped entry.
        let ts_unscoped = Tombstone::new(
            alice(),
            vec![Partition::Curated],
            vec![digest_a()],
            UnixMillis(150_000),
        );
        assert!(matches!(
            check_read(&ctx_a, &entry, &[ts_unscoped], None),
            ReadVerdict::Accept { .. }
        ));

        // A tombstone scoped to tenant-a blocks the read.
        let ts_same_tenant = Tombstone::for_tenant(
            alice(),
            "tenant-a".to_owned(),
            vec![Partition::Curated],
            vec![],
            UnixMillis(150_000),
        );
        assert!(matches!(
            check_read(&ctx_a, &entry, &[ts_same_tenant], None),
            ReadVerdict::Deny(ReadDeny::TombstoneBlocked)
        ));
    }

    #[test]
    fn cross_tenant_grant_denied_in_check_read() {
        let prov = Provenance::new(alice(), tree(), DataZone::Zone2, UnixMillis(100_000));
        let entry = MemoryEntry::new(
            digest_a(),
            Partition::Curated,
            MemoryScope::tenant_user(alice(), "tenant-a".to_owned()),
            prov,
            None,
        )
        .expect("valid");
        let ctx_wrong_grant = ReadContext {
            reader: bob(),
            reader_tenant: Some("tenant-a".to_owned()),
            grants: vec![
                ReadGrant::new(bob(), alice()),
                ReadGrant::for_tenant(bob(), alice(), "tenant-b".to_owned()),
            ],
            now: UnixMillis(200_000),
        };
        assert!(matches!(
            check_read(&ctx_wrong_grant, &entry, &[], None),
            ReadVerdict::Deny(ReadDeny::AccessDenied)
        ));

        let ctx_matching_grant = ReadContext {
            reader: bob(),
            reader_tenant: Some("tenant-a".to_owned()),
            grants: vec![ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_owned())],
            now: UnixMillis(200_000),
        };
        assert!(matches!(
            check_read(&ctx_matching_grant, &entry, &[], None),
            ReadVerdict::Accept { .. }
        ));
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_zone() -> impl Strategy<Value = DataZone> {
        prop_oneof![
            Just(DataZone::Zone1),
            Just(DataZone::Zone2),
            Just(DataZone::Zone3),
        ]
    }

    fn arb_taint() -> impl Strategy<Value = TaintFlags> {
        (any::<bool>(), any::<bool>()).prop_map(|(u, s)| TaintFlags {
            untrusted_content: u,
            sensitive_data: s,
        })
    }

    proptest! {
        #[test]
        fn tainted_tree_never_reaches_curated(
            taint in arb_taint().prop_filter("must be tainted", |t| t.is_tainted()),
            zone in arb_zone(),
        ) {
            let ctx = WriteContext {
                author: Subject::parse("usr_0000000000001101").unwrap(),
                tree_id: SpiffeId::parse("spiffe://prop.example/tree/p1").unwrap(),
                tree_taint: taint,
                source_zone: zone,
                sensitive_route: false,
                sensitive_route_opted_in: false,
                now: UnixMillis(100_000),
            };
            let v = check_write(
                &ctx,
                Partition::Curated,
                MemoryScope::user(ctx.author.clone()),
                Sha256Digest::from_bytes([7; 32]),
                None,
                &[],
            );
            match v {
                WriteVerdict::Accept { entry, .. } => {
                    prop_assert_ne!(entry.partition(), Partition::Curated);
                }
                WriteVerdict::Deny(_) => {}
            }
        }

        #[test]
        fn scratchpad_always_gets_ttl(
            zone in arb_zone().prop_filter("not zone 1", |z| *z != DataZone::Zone1),
        ) {
            let ctx = WriteContext {
                author: Subject::parse("usr_0000000000002202").unwrap(),
                tree_id: SpiffeId::parse("spiffe://prop.example/tree/p1").unwrap(),
                tree_taint: TaintFlags::CLEAN,
                source_zone: zone,
                sensitive_route: false,
                sensitive_route_opted_in: false,
                now: UnixMillis(100_000),
            };
            let v = check_write(
                &ctx,
                Partition::Scratchpad,
                MemoryScope::user(ctx.author.clone()),
                Sha256Digest::from_bytes([8; 32]),
                None,
                &[],
            );
            match v {
                WriteVerdict::Accept { entry, .. } => {
                    prop_assert!(entry.expires_at().is_some());
                }
                WriteVerdict::Deny(_) => {}
            }
        }

        #[test]
        fn read_zone_never_above_zone2_for_scratchpad(
            partition in Just(Partition::Scratchpad),
            zone in arb_zone().prop_filter("not zone 1", |z| *z != DataZone::Zone1),
        ) {
            let _ = partition;
            let prov = Provenance::new(
                Subject::parse("usr_0000000000003303").unwrap(),
                SpiffeId::parse("spiffe://prop.example/tree/p1").unwrap(),
                zone,
                UnixMillis(50_000),
            );
            let owner = Subject::parse("usr_0000000000003303").unwrap();
            let entry = MemoryEntry::new(
                Sha256Digest::from_bytes([9; 32]),
                Partition::Scratchpad,
                MemoryScope::user(owner.clone()),
                prov,
                Some(3_600_000),
            );
            if let Ok(entry) = entry {
                let ctx = ReadContext {
                    reader: owner,
                    reader_tenant: None,
                    grants: vec![],
                    now: UnixMillis(100_000),
                };
                let v = check_read(&ctx, &entry, &[], None);
                match v {
                    ReadVerdict::Accept { zone, .. } => {
                        prop_assert_eq!(zone, DataZone::Zone3);
                    }
                    ReadVerdict::Deny(_) => {}
                }
            }
        }
    }
}
