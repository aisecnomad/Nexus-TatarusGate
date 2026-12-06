//! Relationship store trait and in-memory implementation.

use crate::error::RelationshipError;
use crate::query::{CheckRequest, CheckResult, LookupRequest, LookupResult};
use crate::tuple::{RelationshipTuple, SubjectRef};
use crate::zookie::Zookie;

/// A synchronous relationship store.
///
/// Callers prefetch the tuples they need before policy evaluation. The store
/// never performs I/O — an adapter loads the graph ahead of time and presents
/// it through this trait.
pub trait RelationshipStore {
    /// Checks whether a subject has a relation on an object.
    ///
    /// # Errors
    ///
    /// Returns [`RelationshipError`] when the store is unavailable or the
    /// request references an unknown type or relation.
    fn check(&self, request: &CheckRequest) -> Result<CheckResult, RelationshipError>;

    /// Looks up all subjects that have a relation on an object.
    ///
    /// # Errors
    ///
    /// Returns [`RelationshipError`] when the store is unavailable or the
    /// request references an unknown type or relation.
    fn lookup(&self, request: &LookupRequest) -> Result<LookupResult, RelationshipError>;
}

/// An in-memory relationship store for testing and development.
///
/// Backed by a `Vec<RelationshipTuple>`. Every query returns a fresh zookie
/// derived from the tuple count (monotonically increasing as tuples are added).
#[derive(Debug, Default)]
pub struct InMemoryStore {
    tuples: Vec<RelationshipTuple>,
}

impl InMemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self { Self::default() }

    /// Adds a relationship tuple.
    pub fn add(&mut self, tuple: RelationshipTuple) {
        self.tuples.push(tuple);
    }

    /// The number of stored tuples.
    #[must_use]
    pub fn len(&self) -> usize { self.tuples.len() }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool { self.tuples.is_empty() }

    fn zookie(&self) -> Zookie {
        Zookie::new(format!("mem:{}", self.tuples.len()))
            .unwrap_or_else(|| Zookie::from_valid(String::from("mem:0")))
    }
}

impl RelationshipStore for InMemoryStore {
    fn check(&self, request: &CheckRequest) -> Result<CheckResult, RelationshipError> {
        let permitted = self.tuples.iter().any(|t| {
            t.object == *request.object()
                && t.relation.as_str() == request.relation().as_str()
                && subject_matches(&t.subject, request.subject())
        });
        Ok(CheckResult::new(permitted, self.zookie()))
    }

    fn lookup(&self, request: &LookupRequest) -> Result<LookupResult, RelationshipError> {
        let subjects: Vec<SubjectRef> = self
            .tuples
            .iter()
            .filter(|t| {
                t.object == *request.object()
                    && t.relation.as_str() == request.relation().as_str()
            })
            .map(|t| t.subject.clone())
            .collect();
        Ok(LookupResult::new(subjects, self.zookie()))
    }
}

fn subject_matches(stored: &SubjectRef, query: &SubjectRef) -> bool {
    stored.object() == query.object() && stored.relation() == query.relation()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tuple::{ObjectRef, Relation};

    fn alice() -> SubjectRef {
        SubjectRef::concrete(ObjectRef::new("user", "alice").unwrap())
    }

    fn bob() -> SubjectRef {
        SubjectRef::concrete(ObjectRef::new("user", "bob").unwrap())
    }

    fn db_resource() -> ObjectRef {
        ObjectRef::new("resource", "db-prod").unwrap()
    }

    fn reader() -> Relation { Relation::new("reader").unwrap() }
    fn writer() -> Relation { Relation::new("writer").unwrap() }

    #[test]
    fn empty_store_denies() {
        let store = InMemoryStore::new();
        let req = CheckRequest::new(db_resource(), reader(), alice());
        let result = store.check(&req).unwrap();
        assert!(!result.is_permitted());
    }

    #[test]
    fn check_finds_matching_tuple() {
        let mut store = InMemoryStore::new();
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        let req = CheckRequest::new(db_resource(), reader(), alice());
        assert!(store.check(&req).unwrap().is_permitted());
    }

    #[test]
    fn check_denies_wrong_subject() {
        let mut store = InMemoryStore::new();
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        let req = CheckRequest::new(db_resource(), reader(), bob());
        assert!(!store.check(&req).unwrap().is_permitted());
    }

    #[test]
    fn check_denies_wrong_relation() {
        let mut store = InMemoryStore::new();
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        let req = CheckRequest::new(db_resource(), writer(), alice());
        assert!(!store.check(&req).unwrap().is_permitted());
    }

    #[test]
    fn lookup_returns_all_subjects() {
        let mut store = InMemoryStore::new();
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: bob(),
        });
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: writer(),
            subject: alice(),
        });

        let req = LookupRequest::new(db_resource(), reader());
        let result = store.lookup(&req).unwrap();
        assert_eq!(result.subjects().len(), 2);
    }

    #[test]
    fn lookup_empty_when_no_matches() {
        let store = InMemoryStore::new();
        let req = LookupRequest::new(db_resource(), reader());
        let result = store.lookup(&req).unwrap();
        assert!(result.subjects().is_empty());
    }

    #[test]
    fn zookie_increases_with_tuples() {
        let mut store = InMemoryStore::new();
        let req = CheckRequest::new(db_resource(), reader(), alice());
        let z1 = store.check(&req).unwrap().zookie().as_str().to_owned();
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        let z2 = store.check(&req).unwrap().zookie().as_str().to_owned();
        assert_ne!(z1, z2);
    }

    #[test]
    fn userset_subject_check() {
        let mut store = InMemoryStore::new();
        let team_member = SubjectRef::userset(
            ObjectRef::new("team", "security").unwrap(),
            "member",
        );
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: team_member.clone(),
        });
        let req = CheckRequest::new(db_resource(), reader(), team_member);
        assert!(store.check(&req).unwrap().is_permitted());
    }

    #[test]
    fn len_and_is_empty() {
        let mut store = InMemoryStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        store.add(RelationshipTuple {
            object: db_resource(),
            relation: reader(),
            subject: alice(),
        });
        assert!(!store.is_empty());
        assert_eq!(store.len(), 1);
    }
}
