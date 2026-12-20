//! Memory entry with mandatory provenance.

use serde::{Deserialize, Serialize};
use tatarus_core::{DataZone, Sha256Digest, SpiffeId, Subject, UnixMillis};

use crate::guard::{MAX_SCRATCHPAD_TTL_MS, MIN_TTL_MS};
use crate::partition::Partition;
use crate::scope::MemoryScope;

/// Who wrote a memory entry and under what conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// The subject (user or service) that authored the entry.
    author: Subject,
    /// The delegation tree that was active when the entry was written.
    tree_id: SpiffeId,
    /// The trust zone of the content that produced this entry.
    source_zone: DataZone,
    /// When the entry was written.
    written_at: UnixMillis,
}

impl Provenance {
    /// Creates a new provenance record.
    #[must_use]
    pub fn new(
        author: Subject,
        tree_id: SpiffeId,
        source_zone: DataZone,
        written_at: UnixMillis,
    ) -> Self {
        Self {
            author,
            tree_id,
            source_zone,
            written_at,
        }
    }

    /// The author of this entry.
    #[must_use]
    pub fn author(&self) -> &Subject {
        &self.author
    }

    /// The delegation tree active at write time.
    #[must_use]
    pub fn tree_id(&self) -> &SpiffeId {
        &self.tree_id
    }

    /// The trust zone of the content that produced this entry.
    #[must_use]
    pub fn source_zone(&self) -> DataZone {
        self.source_zone
    }

    /// When the entry was written.
    #[must_use]
    pub fn written_at(&self) -> UnixMillis {
        self.written_at
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMemoryEntry {
    digest: Sha256Digest,
    partition: Partition,
    scope: MemoryScope,
    provenance: Provenance,
    ttl_ms: Option<u64>,
}

impl TryFrom<RawMemoryEntry> for MemoryEntry {
    type Error = MemoryEntryError;

    fn try_from(raw: RawMemoryEntry) -> Result<Self, Self::Error> {
        Self::new(
            raw.digest,
            raw.partition,
            raw.scope,
            raw.provenance,
            raw.ttl_ms,
        )
    }
}

/// A memory entry with provenance and expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawMemoryEntry")]
pub struct MemoryEntry {
    /// Content-addressed identifier (SHA-256 of the normalised content).
    digest: Sha256Digest,
    /// Which partition this entry lives in.
    partition: Partition,
    /// Who owns this entry.
    scope: MemoryScope,
    /// How this entry was created.
    provenance: Provenance,
    /// Time-to-live in milliseconds from `written_at`. `None` means no
    /// automatic expiry (but erasure requests still apply); only curated
    /// entries may omit it.
    ttl_ms: Option<u64>,
}

/// Why a memory entry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MemoryEntryError {
    /// Scratchpad entries cannot be written from Zone 1 content.
    #[error("scratchpad entries cannot originate from zone 1")]
    ScratchpadFromZone1,
    /// Curated entries must come from Zone 1 or Zone 2 content.
    #[error("curated entries require zone 1 or zone 2 content, got zone {0}")]
    CuratedFromUntrusted(u8),
    /// TTL is too short to be useful (minimum 60 seconds).
    #[error("ttl must be >= 60000 ms, got {0}")]
    TtlTooShort(u64),
    /// Scratchpad entries must expire; an entry without a TTL would keep
    /// unreviewed agent output forever.
    #[error("scratchpad entries require a ttl")]
    ScratchpadWithoutTtl,
    /// Scratchpad TTL exceeds [`MAX_SCRATCHPAD_TTL_MS`].
    #[error("scratchpad ttl must be <= {MAX_SCRATCHPAD_TTL_MS} ms, got {0}")]
    ScratchpadTtlTooLong(u64),
}

impl MemoryEntry {
    /// Creates a validated memory entry.
    ///
    /// A scratchpad entry needs a TTL between [`MIN_TTL_MS`] and
    /// [`MAX_SCRATCHPAD_TTL_MS`]; a curated entry's retention is
    /// policy-chosen and may be unbounded.
    pub fn new(
        digest: Sha256Digest,
        partition: Partition,
        scope: MemoryScope,
        provenance: Provenance,
        ttl_ms: Option<u64>,
    ) -> Result<Self, MemoryEntryError> {
        // Scratchpad entries are agent-written and never from zone 1.
        if partition == Partition::Scratchpad && provenance.source_zone == DataZone::Zone1 {
            return Err(MemoryEntryError::ScratchpadFromZone1);
        }
        // Curated entries must come from trusted content.
        if partition == Partition::Curated {
            let zone_num = provenance.source_zone.as_number();
            if zone_num > 2 {
                return Err(MemoryEntryError::CuratedFromUntrusted(zone_num));
            }
        }
        // TTL floor of 60 seconds.
        if let Some(ttl) = ttl_ms.filter(|ttl| *ttl < MIN_TTL_MS) {
            return Err(MemoryEntryError::TtlTooShort(ttl));
        }
        // Scratchpad entries always expire, within the scratchpad lifetime.
        if partition == Partition::Scratchpad {
            match ttl_ms {
                None => return Err(MemoryEntryError::ScratchpadWithoutTtl),
                Some(ttl) if ttl > MAX_SCRATCHPAD_TTL_MS => {
                    return Err(MemoryEntryError::ScratchpadTtlTooLong(ttl));
                }
                Some(_) => {}
            }
        }
        Ok(Self {
            digest,
            partition,
            scope,
            provenance,
            ttl_ms,
        })
    }

    /// The content-addressed digest.
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// Which partition the entry lives in.
    #[must_use]
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// Who owns this entry.
    #[must_use]
    pub fn scope(&self) -> &MemoryScope {
        &self.scope
    }

    /// The provenance of this entry.
    #[must_use]
    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }

    /// Whether the entry has expired at the given time.
    #[must_use]
    pub fn is_expired(&self, now: UnixMillis) -> bool {
        match self.ttl_ms {
            None => false,
            Some(ttl) => {
                let written = self.provenance.written_at.as_millis();
                let deadline = written.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
                now.as_millis() >= deadline
            }
        }
    }

    /// The expiry deadline, if the entry has a TTL.
    #[must_use]
    pub fn expires_at(&self) -> Option<UnixMillis> {
        self.ttl_ms.map(|ttl| {
            let written = self.provenance.written_at.as_millis();
            UnixMillis(written.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subject() -> Subject {
        Subject::parse("usr_000000000000aa01").expect("valid")
    }

    fn tree() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/tree/t1").expect("valid")
    }

    fn digest() -> Sha256Digest {
        Sha256Digest::from_bytes([1; 32])
    }

    fn provenance(zone: DataZone) -> Provenance {
        Provenance::new(subject(), tree(), zone, UnixMillis(100_000))
    }

    #[test]
    fn curated_zone1_entry_validates() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Curated,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone1),
            None,
        );
        assert!(entry.is_ok());
    }

    #[test]
    fn curated_zone3_is_refused() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Curated,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone3),
            None,
        );
        assert!(matches!(
            entry,
            Err(MemoryEntryError::CuratedFromUntrusted(3))
        ));
    }

    #[test]
    fn scratchpad_zone1_is_refused() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Scratchpad,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone1),
            None,
        );
        assert!(matches!(entry, Err(MemoryEntryError::ScratchpadFromZone1)));
    }

    #[test]
    fn scratchpad_zone3_validates() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Scratchpad,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone3),
            Some(3_600_000),
        );
        assert!(entry.is_ok());
    }

    #[test]
    fn short_ttl_is_refused() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Scratchpad,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone2),
            Some(59_999),
        );
        assert!(matches!(entry, Err(MemoryEntryError::TtlTooShort(59_999))));
    }

    #[test]
    fn expiry_check() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Scratchpad,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone2),
            Some(60_000),
        )
        .expect("valid");
        assert!(!entry.is_expired(UnixMillis(159_999)));
        assert!(entry.is_expired(UnixMillis(160_000)));
        assert_eq!(entry.expires_at(), Some(UnixMillis(160_000)));
    }

    #[test]
    fn no_ttl_never_expires() {
        let entry = MemoryEntry::new(
            digest(),
            Partition::Curated,
            MemoryScope::user(subject()),
            provenance(DataZone::Zone1),
            None,
        )
        .expect("valid");
        assert!(!entry.is_expired(UnixMillis(i64::MAX)));
        assert_eq!(entry.expires_at(), None);
    }

    #[test]
    fn deserialization_enforces_constructor_invariants_and_rejects_unknown_fields() {
        use serde::de::IntoDeserializer;
        use serde::de::value::{Error as ValError, MapDeserializer};

        #[derive(Clone)]
        enum ProvVal {
            Str(&'static str),
            U8(u8),
            I64(i64),
        }

        impl<'de> IntoDeserializer<'de, ValError> for ProvVal {
            type Deserializer = ProvValDe;
            fn into_deserializer(self) -> Self::Deserializer {
                ProvValDe(self)
            }
        }

        struct ProvValDe(ProvVal);

        impl<'de> serde::Deserializer<'de> for ProvValDe {
            type Error = ValError;
            fn deserialize_any<Vis: serde::de::Visitor<'de>>(
                self,
                vis: Vis,
            ) -> Result<Vis::Value, Self::Error> {
                match self.0 {
                    ProvVal::Str(s) => s.into_deserializer().deserialize_any(vis),
                    ProvVal::U8(n) => vis.visit_u8(n),
                    ProvVal::I64(n) => vis.visit_i64(n),
                }
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        #[derive(Clone)]
        enum FieldVal {
            Str(&'static str),
            OptU64(Option<u64>),
            Scope {
                owner: &'static str,
                tenant: Option<&'static str>,
            },
            Prov {
                author: &'static str,
                tree_id: &'static str,
                zone: u8,
                written_at: i64,
            },
        }

        impl<'de> IntoDeserializer<'de, ValError> for FieldVal {
            type Deserializer = FieldValDe;

            fn into_deserializer(self) -> Self::Deserializer {
                FieldValDe(self)
            }
        }

        struct FieldValDe(FieldVal);

        impl<'de> serde::Deserializer<'de> for FieldValDe {
            type Error = ValError;

            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                match self.0 {
                    FieldVal::Str(s) => s.into_deserializer().deserialize_any(visitor),
                    FieldVal::OptU64(None) => visitor.visit_none(),
                    FieldVal::OptU64(Some(v)) => visitor.visit_u64(v),
                    FieldVal::Scope { owner, tenant } => {
                        let fields = [
                            ("owner", FieldVal::Str(owner)),
                            (
                                "tenant_id",
                                match tenant {
                                    Some(t) => FieldVal::Str(t),
                                    None => FieldVal::OptU64(None),
                                },
                            ),
                        ];
                        let mut map = MapDeserializer::new(fields.into_iter());
                        let res = visitor.visit_map(&mut map)?;
                        map.end()?;
                        Ok(res)
                    }
                    FieldVal::Prov {
                        author,
                        tree_id,
                        zone,
                        written_at,
                    } => {
                        let fields = [
                            ("author", ProvVal::Str(author)),
                            ("tree_id", ProvVal::Str(tree_id)),
                            ("source_zone", ProvVal::U8(zone)),
                            ("written_at", ProvVal::I64(written_at)),
                        ];
                        let mut map = MapDeserializer::new(fields.into_iter());
                        let res = visitor.visit_map(&mut map)?;
                        map.end()?;
                        Ok(res)
                    }
                }
            }

            fn deserialize_option<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                match self.0 {
                    FieldVal::OptU64(None) => visitor.visit_none(),
                    FieldVal::OptU64(Some(v)) => visitor.visit_some(v.into_deserializer()),
                    FieldVal::Str(s) => visitor.visit_some(s.into_deserializer()),
                    FieldVal::Scope { .. } | FieldVal::Prov { .. } => self.deserialize_any(visitor),
                }
            }

            fn deserialize_enum<V: serde::de::Visitor<'de>>(
                self,
                name: &'static str,
                variants: &'static [&'static str],
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                match self.0 {
                    FieldVal::Str(s) => s
                        .into_deserializer()
                        .deserialize_enum(name, variants, visitor),
                    FieldVal::OptU64(_) | FieldVal::Scope { .. } | FieldVal::Prov { .. } => {
                        self.deserialize_any(visitor)
                    }
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf unit unit_struct newtype_struct seq tuple
                tuple_struct map struct identifier ignored_any
            }
        }

        let decode = |partition: &'static str,
                      zone: u8,
                      ttl_ms: Option<u64>,
                      extra: bool|
         -> Result<MemoryEntry, ValError> {
            let mut fields = vec![
                (
                    "digest",
                    FieldVal::Str(
                        "0101010101010101010101010101010101010101010101010101010101010101",
                    ),
                ),
                ("partition", FieldVal::Str(partition)),
                (
                    "scope",
                    FieldVal::Scope {
                        owner: "usr_000000000000aa01",
                        tenant: Some("tenant-a"),
                    },
                ),
                (
                    "provenance",
                    FieldVal::Prov {
                        author: "usr_000000000000aa01",
                        tree_id: "spiffe://test.example/tree/t1",
                        zone,
                        written_at: 100_000,
                    },
                ),
                ("ttl_ms", FieldVal::OptU64(ttl_ms)),
            ];
            if extra {
                fields.push(("unexpected", FieldVal::Str("x")));
            }
            MemoryEntry::deserialize(MapDeserializer::new(fields.into_iter()))
        };

        let expected = MemoryEntry::new(
            digest(),
            Partition::Curated,
            MemoryScope::tenant_user(subject(), "tenant-a".to_owned()),
            provenance(DataZone::Zone2),
            Some(60_000),
        )
        .expect("valid");
        assert_eq!(
            decode("Curated", 2, Some(60_000), false).expect("valid decode"),
            expected
        );

        // Negative: Curated + Zone3, Scratchpad + Zone1, TTL < 60,000 ms,
        // Scratchpad without TTL or above MAX_SCRATCHPAD_TTL_MS, and unknown fields all fail.
        assert!(decode("Curated", 3, Some(60_000), false).is_err());
        assert!(decode("Scratchpad", 1, Some(60_000), false).is_err());
        assert!(decode("Scratchpad", 2, Some(1), false).is_err());
        assert!(decode("Scratchpad", 2, None, false).is_err());
        assert!(decode("Scratchpad", 2, Some(u64::MAX), false).is_err());
        assert!(decode("Scratchpad", 2, Some(MAX_SCRATCHPAD_TTL_MS + 1), false).is_err());
        assert!(decode("Scratchpad", 2, Some(MAX_SCRATCHPAD_TTL_MS), false).is_ok());
        assert!(decode("Curated", 2, Some(60_000), true).is_err());
    }

    #[test]
    fn scratchpad_rejects_missing_or_unbounded_ttl() {
        assert_eq!(
            MemoryEntry::new(
                digest(),
                Partition::Scratchpad,
                MemoryScope::user(subject()),
                provenance(DataZone::Zone2),
                None,
            ),
            Err(MemoryEntryError::ScratchpadWithoutTtl)
        );
        assert_eq!(
            MemoryEntry::new(
                digest(),
                Partition::Scratchpad,
                MemoryScope::user(subject()),
                provenance(DataZone::Zone2),
                Some(u64::MAX),
            ),
            Err(MemoryEntryError::ScratchpadTtlTooLong(u64::MAX))
        );
        assert_eq!(
            MemoryEntry::new(
                digest(),
                Partition::Scratchpad,
                MemoryScope::user(subject()),
                provenance(DataZone::Zone2),
                Some(MAX_SCRATCHPAD_TTL_MS + 1),
            ),
            Err(MemoryEntryError::ScratchpadTtlTooLong(
                MAX_SCRATCHPAD_TTL_MS + 1
            ))
        );
        assert!(
            MemoryEntry::new(
                digest(),
                Partition::Scratchpad,
                MemoryScope::user(subject()),
                provenance(DataZone::Zone2),
                Some(MAX_SCRATCHPAD_TTL_MS),
            )
            .is_ok()
        );
    }
}
