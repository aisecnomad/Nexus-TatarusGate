//! Memory scoping and cross-user read grants.
//!
//! Every memory entry is owned by exactly one subject. Reading another
//! user's entries requires an explicit [`ReadGrant`] that names both the
//! reader and the owner. This enforces document permissions at retrieval
//! time, preventing the index from leaking across users.

use serde::{Deserialize, Serialize};
use tatarus_core::Subject;

/// Who owns a memory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryScope {
    /// The owning subject.
    owner: Subject,
    /// Optional tenant boundary. When set, only subjects in the same
    /// tenant may receive a read grant. Must be present (explicit `null` for
    /// unscoped entries) on deserialize so legacy records fail closed.
    #[serde(deserialize_with = "Option::deserialize")]
    tenant_id: Option<String>,
}

impl MemoryScope {
    /// A scope owned by a single user with no tenant boundary.
    #[must_use]
    pub fn user(owner: Subject) -> Self {
        Self {
            owner,
            tenant_id: None,
        }
    }

    /// A scope owned by a single user within a tenant.
    #[must_use]
    pub fn tenant_user(owner: Subject, tenant_id: String) -> Self {
        Self {
            owner,
            tenant_id: Some(tenant_id),
        }
    }

    /// The owning subject.
    #[must_use]
    pub fn owner(&self) -> &Subject {
        &self.owner
    }

    /// The tenant boundary, if any.
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }
}

/// A grant that allows one subject to read another's memory entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadGrant {
    /// Who may read.
    reader: Subject,
    /// Whose entries they may read.
    owner: Subject,
    /// Optional tenant boundary. Must match the entry's [`MemoryScope::tenant_id`];
    /// an unscoped grant never unlocks a tenant-scoped entry and a grant issued
    /// for one tenant never applies to another. Must be present (explicit `null`
    /// for unscoped grants) on deserialize so legacy records fail closed.
    #[serde(deserialize_with = "Option::deserialize")]
    tenant_id: Option<String>,
}

impl ReadGrant {
    /// Creates a new unscoped read grant (applies only to unscoped user entries).
    #[must_use]
    pub fn new(reader: Subject, owner: Subject) -> Self {
        Self {
            reader,
            owner,
            tenant_id: None,
        }
    }

    /// Creates a new read grant scoped to a specific tenant.
    #[must_use]
    pub fn for_tenant(reader: Subject, owner: Subject, tenant_id: String) -> Self {
        Self {
            reader,
            owner,
            tenant_id: Some(tenant_id),
        }
    }

    /// The reader.
    #[must_use]
    pub fn reader(&self) -> &Subject {
        &self.reader
    }

    /// Whose entries the reader may access.
    #[must_use]
    pub fn owner(&self) -> &Subject {
        &self.owner
    }

    /// The tenant boundary this grant applies to, if any.
    #[must_use]
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }
}

/// Checks whether a subject may read an entry in the given scope.
///
/// Returns `true` if the reader is within the entry's tenant boundary (when
/// set) and either owns the entry or holds a matching [`ReadGrant`] scoped to
/// the exact same tenant boundary.
/// Cross-tenant reads are always denied, even for the same subject identifier.
#[must_use]
pub fn check_read_access(
    reader: &Subject,
    scope: &MemoryScope,
    reader_tenant: Option<&str>,
    grants: &[ReadGrant],
) -> bool {
    // Cross-tenant reads are always denied, even when the owning Subject appears
    // in another tenant or lacks an authenticated tenant context.
    if let Some(entry_tenant) = scope.tenant_id() {
        match reader_tenant {
            Some(rt) if rt == entry_tenant => {}
            _ => return false,
        }
    }
    // Within the matching tenant (or an unscoped user entry), the owner can read.
    if reader == scope.owner() {
        return true;
    }
    // Check for a matching grant scoped to the exact same tenant boundary.
    grants.iter().any(|g| {
        g.reader() == reader && g.owner() == scope.owner() && g.tenant_id() == scope.tenant_id()
    })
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

    #[test]
    fn owner_can_always_read() {
        let scope = MemoryScope::user(alice());
        assert!(check_read_access(&alice(), &scope, None, &[]));
    }

    #[test]
    fn owner_in_matching_tenant_can_read_own_tenant_scoped_entry() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        assert!(check_read_access(&alice(), &scope, Some("tenant-a"), &[]));
    }

    #[test]
    fn owner_cannot_read_own_entry_across_tenant_boundary_or_without_tenant() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        assert!(!check_read_access(&alice(), &scope, Some("tenant-b"), &[]));
        assert!(!check_read_access(&alice(), &scope, None, &[]));
    }

    #[test]
    fn non_owner_without_grant_is_denied() {
        let scope = MemoryScope::user(alice());
        assert!(!check_read_access(&bob(), &scope, None, &[]));
    }

    #[test]
    fn grant_allows_cross_user_read() {
        let scope = MemoryScope::user(alice());
        let grant = ReadGrant::new(bob(), alice());
        assert!(check_read_access(&bob(), &scope, None, &[grant]));
    }

    #[test]
    fn cross_tenant_read_is_always_denied() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        let grant = ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_string());
        assert!(!check_read_access(
            &bob(),
            &scope,
            Some("tenant-b"),
            &[grant]
        ));
    }

    #[test]
    fn same_tenant_grant_works() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        let grant = ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_string());
        assert!(check_read_access(
            &bob(),
            &scope,
            Some("tenant-a"),
            &[grant]
        ));
    }

    #[test]
    fn unscoped_grant_cannot_read_tenant_scoped_entry() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        let grant = ReadGrant::new(bob(), alice());
        assert!(!check_read_access(
            &bob(),
            &scope,
            Some("tenant-a"),
            &[grant]
        ));
    }

    #[test]
    fn foreign_tenant_grant_cannot_read_entry_even_when_reader_in_entry_tenant() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        let grant = ReadGrant::for_tenant(bob(), alice(), "tenant-b".to_string());
        assert!(!check_read_access(
            &bob(),
            &scope,
            Some("tenant-a"),
            &[grant]
        ));
    }

    #[test]
    fn tenant_scoped_grant_cannot_read_unscoped_entry() {
        let scope = MemoryScope::user(alice());
        let grant = ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_string());
        assert!(!check_read_access(
            &bob(),
            &scope,
            Some("tenant-a"),
            &[grant]
        ));
    }

    #[test]
    fn no_tenant_reader_cannot_read_tenant_scoped_entry() {
        let scope = MemoryScope::tenant_user(alice(), "tenant-a".to_string());
        let grant = ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_string());
        assert!(!check_read_access(&bob(), &scope, None, &[grant]));
    }

    #[test]
    fn legacy_omitted_tenant_id_fails_closed_for_scope_and_grant() {
        use serde::de::value::{Error, MapDeserializer};
        use serde::de::{IntoDeserializer, Visitor};

        enum Field {
            Subject(&'static str),
            Tenant(Option<&'static str>),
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
                    Self::Subject(id) => visitor.visit_str(id),
                    Self::Tenant(None) => visitor.visit_none(),
                    Self::Tenant(Some(id)) => visitor.visit_some(id.into_deserializer()),
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        let decode_scope = |tenant: Option<Option<&'static str>>| {
            let mut fields = vec![("owner", Field::Subject("usr_000000000000aa01"))];
            if let Some(t) = tenant {
                fields.push(("tenant_id", Field::Tenant(t)));
            }
            MemoryScope::deserialize(MapDeserializer::new(fields.into_iter()))
        };
        assert!(
            decode_scope(None)
                .unwrap_err()
                .to_string()
                .contains("tenant_id")
        );
        assert_eq!(
            decode_scope(Some(None)).unwrap(),
            MemoryScope::user(alice())
        );
        assert_eq!(
            decode_scope(Some(Some("tenant-a"))).unwrap(),
            MemoryScope::tenant_user(alice(), "tenant-a".to_owned())
        );

        let decode_grant = |tenant: Option<Option<&'static str>>| {
            let mut fields = vec![
                ("reader", Field::Subject("usr_000000000000bb02")),
                ("owner", Field::Subject("usr_000000000000aa01")),
            ];
            if let Some(t) = tenant {
                fields.push(("tenant_id", Field::Tenant(t)));
            }
            ReadGrant::deserialize(MapDeserializer::new(fields.into_iter()))
        };
        assert!(
            decode_grant(None)
                .unwrap_err()
                .to_string()
                .contains("tenant_id")
        );
        assert_eq!(
            decode_grant(Some(None)).unwrap(),
            ReadGrant::new(bob(), alice())
        );
        assert_eq!(
            decode_grant(Some(Some("tenant-a"))).unwrap(),
            ReadGrant::for_tenant(bob(), alice(), "tenant-a".to_owned())
        );
    }
}
