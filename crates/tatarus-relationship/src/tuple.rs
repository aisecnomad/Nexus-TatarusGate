//! Relationship tuples: the core data model.

use serde::{Deserialize, Serialize};

/// A reference to a typed object in the relationship graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectRef {
    object_type: String,
    object_id: String,
}

impl ObjectRef {
    /// Builds an object reference.
    ///
    /// # Errors
    /// Returns `None` when either field is empty.
    #[must_use]
    pub fn new(object_type: impl Into<String>, object_id: impl Into<String>) -> Option<Self> {
        let object_type = object_type.into();
        let object_id = object_id.into();
        if object_type.is_empty() || object_id.is_empty() {
            return None;
        }
        Some(Self { object_type, object_id })
    }

    /// The type namespace (e.g. `"team"`, `"resource"`, `"agent"`).
    #[must_use]
    pub fn object_type(&self) -> &str { &self.object_type }

    /// The opaque identifier within the type.
    #[must_use]
    pub fn object_id(&self) -> &str { &self.object_id }
}

impl core::fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.object_type, self.object_id)
    }
}

/// A reference to a subject — either a concrete object or a userset.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SubjectRef {
    object: ObjectRef,
    relation: Option<String>,
}

impl SubjectRef {
    /// A concrete subject (e.g. `user:alice`).
    #[must_use]
    pub fn concrete(object: ObjectRef) -> Self {
        Self { object, relation: None }
    }

    /// A userset subject (e.g. `team:security#member`).
    #[must_use]
    pub fn userset(object: ObjectRef, relation: impl Into<String>) -> Self {
        Self {
            object,
            relation: Some(relation.into()),
        }
    }

    /// The subject's object reference.
    #[must_use]
    pub fn object(&self) -> &ObjectRef { &self.object }

    /// The relation, if this is a userset reference.
    #[must_use]
    pub fn relation(&self) -> Option<&str> { self.relation.as_deref() }
}

impl core::fmt::Display for SubjectRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.object)?;
        if let Some(ref rel) = self.relation {
            write!(f, "#{rel}")?;
        }
        Ok(())
    }
}

/// A named relation between an object type and its subjects.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Relation(String);

impl Relation {
    /// Creates a relation name.
    ///
    /// # Errors
    /// Returns `None` when the name is empty.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Option<Self> {
        let name = name.into();
        if name.is_empty() { return None; }
        Some(Self(name))
    }

    /// The relation name.
    #[must_use]
    pub fn as_str(&self) -> &str { &self.0 }
}

impl core::fmt::Display for Relation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A single relationship tuple: `object#relation@subject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipTuple {
    /// The object this tuple is about.
    pub object: ObjectRef,
    /// The relation.
    pub relation: Relation,
    /// The subject that holds the relation.
    pub subject: SubjectRef,
}

impl core::fmt::Display for RelationshipTuple {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_ref_rejects_empty() {
        assert!(ObjectRef::new("", "id").is_none());
        assert!(ObjectRef::new("type", "").is_none());
    }

    #[test]
    fn object_ref_display() {
        let obj = ObjectRef::new("team", "security").unwrap();
        assert_eq!(obj.to_string(), "team:security");
    }

    #[test]
    fn subject_ref_concrete_display() {
        let obj = ObjectRef::new("user", "alice").unwrap();
        let sub = SubjectRef::concrete(obj);
        assert_eq!(sub.to_string(), "user:alice");
    }

    #[test]
    fn subject_ref_userset_display() {
        let obj = ObjectRef::new("team", "security").unwrap();
        let sub = SubjectRef::userset(obj, "member");
        assert_eq!(sub.to_string(), "team:security#member");
    }

    #[test]
    fn relation_rejects_empty() {
        assert!(Relation::new("").is_none());
    }

    #[test]
    fn tuple_display() {
        let tuple = RelationshipTuple {
            object: ObjectRef::new("resource", "db-prod").unwrap(),
            relation: Relation::new("reader").unwrap(),
            subject: SubjectRef::concrete(ObjectRef::new("user", "bob").unwrap()),
        };
        assert_eq!(tuple.to_string(), "resource:db-prod#reader@user:bob");
    }

    #[test]
    fn tuple_with_userset_subject() {
        let tuple = RelationshipTuple {
            object: ObjectRef::new("resource", "api").unwrap(),
            relation: Relation::new("writer").unwrap(),
            subject: SubjectRef::userset(
                ObjectRef::new("team", "platform").unwrap(),
                "member",
            ),
        };
        assert_eq!(
            tuple.to_string(),
            "resource:api#writer@team:platform#member"
        );
    }
}
