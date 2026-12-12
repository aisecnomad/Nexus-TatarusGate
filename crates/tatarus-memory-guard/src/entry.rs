//! Memory entry with mandatory provenance.

use serde::{Deserialize, Serialize};
use tatarus_core::{DataZone, Sha256Digest, SpiffeId, Subject, UnixMillis};

use crate::partition::Partition;
use crate::scope::MemoryScope;

/// Who wrote a memory entry and under what conditions.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// A memory entry with provenance and expiry.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// automatic expiry (but erasure requests still apply).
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
}

impl MemoryEntry {
    /// Creates a validated memory entry.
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
        if ttl_ms.is_some_and(|ttl| ttl < 60_000) {
            return Err(MemoryEntryError::TtlTooShort(ttl_ms.unwrap_or(0)));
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
}
