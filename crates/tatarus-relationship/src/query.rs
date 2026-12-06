//! Query and result types for relationship checks and lookups.

use crate::tuple::{ObjectRef, Relation, SubjectRef};
use crate::zookie::Zookie;

/// A permission check: does `subject` have `relation` on `object`?
#[derive(Debug, Clone)]
pub struct CheckRequest {
    object: ObjectRef,
    relation: Relation,
    subject: SubjectRef,
    at: Option<Zookie>,
}

impl CheckRequest {
    /// Builds a check request.
    #[must_use]
    pub fn new(object: ObjectRef, relation: Relation, subject: SubjectRef) -> Self {
        Self { object, relation, subject, at: None }
    }

    /// Sets a consistency token for snapshot-at semantics.
    #[must_use]
    pub fn at_snapshot(mut self, zookie: Zookie) -> Self {
        self.at = Some(zookie);
        self
    }

    /// The object being checked.
    #[must_use]
    pub fn object(&self) -> &ObjectRef { &self.object }

    /// The relation being checked.
    #[must_use]
    pub fn relation(&self) -> &Relation { &self.relation }

    /// The subject claiming the relation.
    #[must_use]
    pub fn subject(&self) -> &SubjectRef { &self.subject }

    /// The consistency token, if any.
    #[must_use]
    pub fn zookie(&self) -> Option<&Zookie> { self.at.as_ref() }
}

/// The result of a permission check.
#[derive(Debug, Clone)]
pub struct CheckResult {
    permitted: bool,
    zookie: Zookie,
}

impl CheckResult {
    /// Builds a result.
    #[must_use]
    pub fn new(permitted: bool, zookie: Zookie) -> Self {
        Self { permitted, zookie }
    }

    /// Whether the relationship holds.
    #[must_use]
    pub fn is_permitted(&self) -> bool { self.permitted }

    /// The consistency token for this answer.
    #[must_use]
    pub fn zookie(&self) -> &Zookie { &self.zookie }
}

/// A lookup request: find all subjects that have `relation` on `object`.
#[derive(Debug, Clone)]
pub struct LookupRequest {
    object: ObjectRef,
    relation: Relation,
    at: Option<Zookie>,
}

impl LookupRequest {
    /// Builds a lookup request.
    #[must_use]
    pub fn new(object: ObjectRef, relation: Relation) -> Self {
        Self { object, relation, at: None }
    }

    /// Sets a consistency token.
    #[must_use]
    pub fn at_snapshot(mut self, zookie: Zookie) -> Self {
        self.at = Some(zookie);
        self
    }

    /// The object to look up.
    #[must_use]
    pub fn object(&self) -> &ObjectRef { &self.object }

    /// The relation to look up.
    #[must_use]
    pub fn relation(&self) -> &Relation { &self.relation }

    /// The consistency token, if any.
    #[must_use]
    pub fn zookie(&self) -> Option<&Zookie> { self.at.as_ref() }
}

/// The result of a lookup.
#[derive(Debug, Clone)]
pub struct LookupResult {
    subjects: Vec<SubjectRef>,
    zookie: Zookie,
}

impl LookupResult {
    /// Builds a result.
    #[must_use]
    pub fn new(subjects: Vec<SubjectRef>, zookie: Zookie) -> Self {
        Self { subjects, zookie }
    }

    /// The subjects that hold the relation.
    #[must_use]
    pub fn subjects(&self) -> &[SubjectRef] { &self.subjects }

    /// The consistency token for this answer.
    #[must_use]
    pub fn zookie(&self) -> &Zookie { &self.zookie }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj() -> ObjectRef { ObjectRef::new("resource", "db").unwrap() }
    fn rel() -> Relation { Relation::new("reader").unwrap() }
    fn sub() -> SubjectRef {
        SubjectRef::concrete(ObjectRef::new("user", "alice").unwrap())
    }

    #[test]
    fn check_request_accessors() {
        let req = CheckRequest::new(obj(), rel(), sub());
        assert_eq!(req.object().object_type(), "resource");
        assert_eq!(req.relation().as_str(), "reader");
        assert!(req.zookie().is_none());
    }

    #[test]
    fn check_request_with_zookie() {
        let req = CheckRequest::new(obj(), rel(), sub())
            .at_snapshot(Zookie::new("z1").unwrap());
        assert!(req.zookie().is_some());
    }

    #[test]
    fn check_result_permitted() {
        let r = CheckResult::new(true, Zookie::new("z").unwrap());
        assert!(r.is_permitted());
    }

    #[test]
    fn check_result_denied() {
        let r = CheckResult::new(false, Zookie::new("z").unwrap());
        assert!(!r.is_permitted());
    }

    #[test]
    fn lookup_request_accessors() {
        let req = LookupRequest::new(obj(), rel());
        assert_eq!(req.object().object_id(), "db");
        assert!(req.zookie().is_none());
    }

    #[test]
    fn lookup_result_subjects() {
        let r = LookupResult::new(vec![sub()], Zookie::new("z").unwrap());
        assert_eq!(r.subjects().len(), 1);
    }
}
