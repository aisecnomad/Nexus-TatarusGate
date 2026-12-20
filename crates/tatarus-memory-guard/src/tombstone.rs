//! Erasure tombstones.
//!
//! When a data-subject erasure deletes memory entries, a tombstone is
//! created that persists until every backup predating the erasure has
//! expired. On every read the guard checks tombstones first and serves no
//! record from a partition a tombstone names, even one that a restore
//! brings back.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, Subject, UnixMillis};

use crate::partition::Partition;

/// The state of an erasure request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErasureState {
    /// The orchestrator has recorded the intent but has not confirmed
    /// deletion at every provider.
    Pending,
    /// Every provider confirmed the subject's records were deleted.
    Confirmed,
    /// A legal hold has suspended this erasure.
    Held,
}

/// A tombstone that blocks reads of erased entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    /// The data subject whose entries were erased.
    subject: Subject,
    /// The tenant or an explicit null for unscoped user entries. Using
    /// deserialize_with makes Serde require the field even for an Option.
    #[serde(deserialize_with = "Option::deserialize")]
    tenant_id: Option<String>,
    /// Partitions the erasure covers.
    partitions: Vec<Partition>,
    /// Content digests of the individual writes the erasure removes.
    write_digests: Vec<Sha256Digest>,
    /// When the erasure was requested.
    requested_at: UnixMillis,
    /// Current state.
    state: ErasureState,
}

impl Tombstone {
    /// Creates a new unscoped tombstone in the `Pending` state.
    #[must_use]
    pub fn new(
        subject: Subject,
        partitions: Vec<Partition>,
        write_digests: Vec<Sha256Digest>,
        requested_at: UnixMillis,
    ) -> Self {
        Self {
            subject,
            tenant_id: None,
            partitions,
            write_digests,
            requested_at,
            state: ErasureState::Pending,
        }
    }

    /// Creates a new tenant-scoped tombstone in the `Pending` state.
    #[must_use]
    pub fn for_tenant(
        subject: Subject,
        tenant_id: String,
        partitions: Vec<Partition>,
        write_digests: Vec<Sha256Digest>,
        requested_at: UnixMillis,
    ) -> Self {
        Self {
            subject,
            tenant_id: Some(tenant_id),
            partitions,
            write_digests,
            requested_at,
            state: ErasureState::Pending,
        }
    }

    /// The erased subject.
    #[must_use]
    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The tenant boundary this tombstone applies to, if any.
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    /// Partitions this tombstone covers.
    #[must_use]
    pub fn partitions(&self) -> &[Partition] {
        &self.partitions
    }

    /// Individual write digests the erasure removes.
    #[must_use]
    pub fn write_digests(&self) -> &[Sha256Digest] {
        &self.write_digests
    }

    /// When the erasure was requested.
    #[must_use]
    pub fn requested_at(&self) -> UnixMillis {
        self.requested_at
    }

    /// Current erasure state.
    #[must_use]
    pub fn state(&self) -> ErasureState {
        self.state
    }

    /// Whether reads from the given partition are blocked by this
    /// tombstone.
    #[must_use]
    pub fn blocks_partition(&self, partition: Partition) -> bool {
        self.partitions.contains(&partition)
    }

    /// Whether a specific write digest is covered by this tombstone.
    #[must_use]
    pub fn blocks_digest(&self, digest: &Sha256Digest) -> bool {
        self.write_digests.contains(digest)
    }

    /// Advances from `Pending` to `Confirmed`. Returns `false` if the
    /// tombstone is not in `Pending` state.
    pub fn confirm(&mut self) -> bool {
        if self.state == ErasureState::Pending {
            self.state = ErasureState::Confirmed;
            true
        } else {
            false
        }
    }

    /// Places a legal hold, suspending the erasure. Returns `false` if
    /// already held.
    pub fn hold(&mut self) -> bool {
        if self.state == ErasureState::Held {
            false
        } else {
            self.state = ErasureState::Held;
            true
        }
    }

    /// Lifts a legal hold, returning to `Pending`. Returns `false` if
    /// not held.
    pub fn release_hold(&mut self) -> bool {
        if self.state == ErasureState::Held {
            self.state = ErasureState::Pending;
            true
        } else {
            false
        }
    }
}

/// A record of a completed erasure for audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureRecord {
    /// The tombstone that was fulfilled.
    pub tombstone: Tombstone,
    /// When all providers confirmed deletion.
    pub confirmed_at: UnixMillis,
    /// How many entries were removed across all providers.
    pub entries_removed: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::Sha256Digest;

    fn subject() -> Subject {
        Subject::parse("usr_000000000000aa01").expect("valid")
    }

    fn digest_a() -> Sha256Digest {
        Sha256Digest::from_bytes([1; 32])
    }

    fn digest_b() -> Sha256Digest {
        Sha256Digest::from_bytes([2; 32])
    }

    #[test]
    fn decoding_requires_tenant_id_even_for_unscoped_tombstones() {
        use serde::de::value::{Error, MapDeserializer, SeqDeserializer};
        use serde::de::{IntoDeserializer, Visitor};

        enum Field {
            Subject,
            Tenant(Option<&'static str>),
            EmptyList,
            Time,
            Pending,
        }

        impl<'de> IntoDeserializer<'de, Error> for Field {
            type Deserializer = Self;

            fn into_deserializer(self) -> Self {
                self
            }
        }

        impl<'de> serde::Deserializer<'de> for Field {
            type Error = Error;

            fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
                match self {
                    Self::Subject => visitor.visit_str("usr_000000000000aa01"),
                    Self::Tenant(None) => visitor.visit_none(),
                    Self::Tenant(Some(id)) => visitor.visit_some(id.into_deserializer()),
                    Self::EmptyList => {
                        visitor.visit_seq(SeqDeserializer::new(std::iter::empty::<&str>()))
                    }
                    Self::Time => visitor.visit_i64(100_000),
                    Self::Pending => visitor.visit_enum("Pending".into_deserializer()),
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        let decode = |tenant: Option<Field>| {
            let mut fields = vec![
                ("subject", Field::Subject),
                ("partitions", Field::EmptyList),
                ("write_digests", Field::EmptyList),
                ("requested_at", Field::Time),
                ("state", Field::Pending),
            ];
            if let Some(value) = tenant {
                fields.push(("tenant_id", value));
            }
            Tombstone::deserialize(MapDeserializer::new(fields.into_iter()))
        };
        assert!(decode(None).unwrap_err().to_string().contains("tenant_id"));
        for tenant in [None, Some("tenant-a")] {
            let decoded = decode(Some(Field::Tenant(tenant))).unwrap();
            assert_eq!(decoded.tenant_id(), tenant);
        }
    }

    #[test]
    fn new_tombstone_is_pending() {
        let ts = Tombstone::new(
            subject(),
            vec![Partition::Curated, Partition::Scratchpad],
            vec![digest_a()],
            UnixMillis(100_000),
        );
        assert_eq!(ts.state(), ErasureState::Pending);
    }

    #[test]
    fn blocks_partition_checks() {
        let ts = Tombstone::new(
            subject(),
            vec![Partition::Scratchpad],
            vec![],
            UnixMillis(100_000),
        );
        assert!(ts.blocks_partition(Partition::Scratchpad));
        assert!(!ts.blocks_partition(Partition::Curated));
    }

    #[test]
    fn blocks_digest_checks() {
        let ts = Tombstone::new(
            subject(),
            vec![],
            vec![digest_a(), digest_b()],
            UnixMillis(100_000),
        );
        assert!(ts.blocks_digest(&digest_a()));
        assert!(!ts.blocks_digest(&Sha256Digest::from_bytes([99; 32])));
    }

    #[test]
    fn confirm_transitions_from_pending() {
        let mut ts = Tombstone::new(
            subject(),
            vec![Partition::Curated],
            vec![],
            UnixMillis(100_000),
        );
        assert!(ts.confirm());
        assert_eq!(ts.state(), ErasureState::Confirmed);
        assert!(!ts.confirm());
    }

    #[test]
    fn hold_and_release() {
        let mut ts = Tombstone::new(
            subject(),
            vec![Partition::Curated],
            vec![],
            UnixMillis(100_000),
        );
        assert!(ts.hold());
        assert_eq!(ts.state(), ErasureState::Held);
        assert!(!ts.hold());
        assert!(ts.release_hold());
        assert_eq!(ts.state(), ErasureState::Pending);
        assert!(!ts.release_hold());
    }

    #[test]
    fn erasure_record_captures_completion() {
        let mut ts = Tombstone::new(
            subject(),
            vec![Partition::Curated, Partition::Scratchpad],
            vec![digest_a()],
            UnixMillis(100_000),
        );
        ts.confirm();
        let record = ErasureRecord {
            tombstone: ts,
            confirmed_at: UnixMillis(200_000),
            entries_removed: 42,
        };
        assert_eq!(record.entries_removed, 42);
        assert_eq!(record.tombstone.state(), ErasureState::Confirmed);
    }
}
