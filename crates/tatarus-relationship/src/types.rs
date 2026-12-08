//! Strict, injection-safe types for OpenFGA/ReBAC relationship and task-scope
//! checks (`ARCH-181`, `POL-010`, `POL-128`, `POL-129`).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum byte length of a validated identifier segment (`type`, `id`,
/// `relation`, `task_id`).
pub const MAX_IDENT_LEN: usize = 128;

/// Maximum number of records allowed in a single [`TaskScope`] set.
pub const MAX_TASK_RECORDS: usize = 4_096;

/// Error returned when parsing a ReBAC identifier or narrowing a [`TaskScope`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TypeError {
    /// Identifier segment was empty or exceeded [`MAX_IDENT_LEN`].
    #[error("identifier `{kind}` must be 1..={MAX_IDENT_LEN} bytes")]
    InvalidLength {
        /// Field name.
        kind: &'static str,
    },
    /// Identifier contained disallowed characters (OpenFGA tuple-injection defense).
    #[error("identifier `{kind}` contains forbidden characters")]
    InvalidCharacters {
        /// Field name.
        kind: &'static str,
    },
    /// Record reference was not in canonical `<object_type>:<object_id>` form.
    #[error("record reference must have `<object_type>:<object_id>` form")]
    InvalidRecordRef,
    /// Task scope exceeded [`MAX_TASK_RECORDS`].
    #[error("task scope exceeds maximum of {MAX_TASK_RECORDS} records")]
    TooManyRecords,
    /// Downstream hop attempted to widen or restore a record outside the parent
    /// task scope (`POL-128`).
    #[error("task scope cannot widen: record `{record}` is not in parent scope")]
    ScopeWidening {
        /// Record that was not in the parent scope.
        record: String,
    },
}

fn validate_segment(kind: &'static str, raw: &str) -> Result<(), TypeError> {
    if raw.is_empty() || raw.len() > MAX_IDENT_LEN {
        return Err(TypeError::InvalidLength { kind });
    }
    if raw == "." || raw.contains("..") {
        return Err(TypeError::InvalidCharacters { kind });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(TypeError::InvalidCharacters { kind });
    }
    Ok(())
}

/// Canonical OpenFGA object reference `<object_type>:<object_id>` (e.g.
/// `customer:cust_42`, `order:ord_901`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RecordRef {
    object_type: String,
    object_id: String,
}

impl RecordRef {
    /// Parses `<object_type>:<object_id>`, rejecting tuple-syntax injection
    /// characters (`#`, `@`, whitespace, control chars, multiple colons) and
    /// `.`/`..` path-traversal segments.
    ///
    /// # Errors
    /// Returns [`TypeError`] if the string is malformed or exceeds bounds.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        let Some((object_type, object_id)) = raw.split_once(':') else {
            return Err(TypeError::InvalidRecordRef);
        };
        if object_id.contains(':') {
            return Err(TypeError::InvalidRecordRef);
        }
        validate_segment("object_type", object_type)?;
        validate_segment("object_id", object_id)?;
        Ok(Self {
            object_type: object_type.to_owned(),
            object_id: object_id.to_owned(),
        })
    }

    /// Object type segment (before `:`).
    #[must_use]
    pub fn object_type(&self) -> &str {
        &self.object_type
    }

    /// Object ID segment (after `:`).
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    /// Canonical `<object_type>:<object_id>` spelling.
    #[must_use]
    pub fn as_canonical(&self) -> String {
        format!("{}:{}", self.object_type, self.object_id)
    }
}

impl fmt::Display for RecordRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.object_type, self.object_id)
    }
}

impl TryFrom<String> for RecordRef {
    type Error = TypeError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<RecordRef> for String {
    fn from(value: RecordRef) -> Self {
        value.as_canonical()
    }
}

/// Validated ReBAC relation name (e.g. `viewer`, `editor`, `owner`, `can_refund`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Relation(String);

impl Relation {
    /// Parses a validated relation name (`[a-zA-Z0-9_.-]+`, `<= 128` bytes,
    /// excluding `.` and `..`).
    ///
    /// # Errors
    /// Returns [`TypeError`] on invalid length or characters.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        validate_segment("relation", raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Relation string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Relation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Relation {
    type Error = TypeError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<Relation> for String {
    fn from(value: Relation) -> Self {
        value.0
    }
}

/// Validated task identifier binding a delegation tree to its allowed record set.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskId(String);

impl TaskId {
    /// Parses a validated task ID (`[a-zA-Z0-9_.-]+`, `<= 128` bytes,
    /// excluding `.` and `..`).
    ///
    /// # Errors
    /// Returns [`TypeError`] on invalid length or characters.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        validate_segment("task_id", raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Task ID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TaskId {
    type Error = TypeError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<TaskId> for String {
    fn from(value: TaskId) -> Self {
        value.0
    }
}

/// Validated OpenFGA store identifier scoping cache isolation across stores.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StoreId(String);

impl StoreId {
    /// Parses a validated store identifier (`[a-zA-Z0-9_.-]+`, `<= 128` bytes,
    /// excluding `.` and `..`).
    ///
    /// # Errors
    /// Returns [`TypeError`] on invalid length or characters.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        validate_segment("store_id", raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Store identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for StoreId {
    type Error = TypeError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<StoreId> for String {
    fn from(value: StoreId) -> Self {
        value.0
    }
}

/// Validated group principal identifier, strictly disjoint from user and service
/// [`Subject`](tatarus_core::Subject) identifiers (`TG-AUD-096`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GroupId(String);

impl GroupId {
    /// Parses a group principal identifier (`<group_type>:<group_id>` or `<group_id>`),
    /// rejecting user (`usr_`, `user:`) and service (`spiffe://`) prefixes as well as
    /// `.`/`..` path segments.
    ///
    /// # Errors
    /// Returns [`TypeError`] if the identifier is malformed or collides with a user/service prefix.
    pub fn parse(raw: &str) -> Result<Self, TypeError> {
        if raw.is_empty() || raw.len() > MAX_IDENT_LEN {
            return Err(TypeError::InvalidLength { kind: "group_id" });
        }
        if raw.starts_with("usr_") || raw.starts_with("spiffe://") {
            return Err(TypeError::InvalidCharacters { kind: "group_id" });
        }
        if let Some((kind_seg, id_seg)) = raw.split_once(':') {
            if id_seg.contains(':') || kind_seg == "user" {
                return Err(TypeError::InvalidCharacters { kind: "group_id" });
            }
            validate_segment("group_type", kind_seg)?;
            validate_segment("group_id", id_seg)?;
        } else {
            validate_segment("group_id", raw)?;
        }
        Ok(Self(raw.to_owned()))
    }

    /// Group identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for GroupId {
    type Error = TypeError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<GroupId> for String {
    fn from(value: GroupId) -> Self {
        value.0
    }
}

/// Monotonically narrowing set of records permitted within a task (`POL-128`, `POL-129`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskScope {
    task_id: TaskId,
    #[serde(deserialize_with = "read_scope_records")]
    records: BTreeSet<RecordRef>,
}

fn insert_scope_record(set: &mut BTreeSet<RecordRef>, record: RecordRef) -> Result<(), TypeError> {
    if set.len() >= MAX_TASK_RECORDS && !set.contains(&record) {
        return Err(TypeError::TooManyRecords);
    }
    set.insert(record);
    Ok(())
}

fn read_scope_records<'de, D>(deserializer: D) -> Result<BTreeSet<RecordRef>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Records;

    impl<'de> serde::de::Visitor<'de> for Records {
        type Value = BTreeSet<RecordRef>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a sequence of at most {MAX_TASK_RECORDS} distinct records"
            )
        }

        fn visit_seq<A>(self, mut records: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut set = BTreeSet::new();
            while let Some(record) = records.next_element()? {
                insert_scope_record(&mut set, record).map_err(serde::de::Error::custom)?;
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(Records)
}

impl TaskScope {
    /// Constructs a new task scope bounded by [`MAX_TASK_RECORDS`].
    ///
    /// # Errors
    /// Returns [`TypeError::TooManyRecords`] if `records` exceeds [`MAX_TASK_RECORDS`].
    pub fn new(
        task_id: TaskId,
        records: impl IntoIterator<Item = RecordRef>,
    ) -> Result<Self, TypeError> {
        let mut set = BTreeSet::new();
        for rec in records {
            insert_scope_record(&mut set, rec)?;
        }
        Ok(Self {
            task_id,
            records: set,
        })
    }

    /// Task identifier.
    #[must_use]
    pub fn task_id(&self) -> &TaskId {
        &self.task_id
    }

    /// Whether `record` is a member of this task's record set.
    #[must_use]
    pub fn contains(&self, record: &RecordRef) -> bool {
        self.records.contains(record)
    }

    /// Number of records currently in scope.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the task scope is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Narrows this task scope to `requested_records` across a delegation hop
    /// (`POL-128`). Refuses any record not already present in `self`.
    ///
    /// # Errors
    /// Returns [`TypeError::ScopeWidening`] if any requested record is absent
    /// from `self`.
    pub fn narrow(
        &self,
        requested_records: impl IntoIterator<Item = RecordRef>,
    ) -> Result<Self, TypeError> {
        let mut narrowed = BTreeSet::new();
        for rec in requested_records {
            if !self.records.contains(&rec) {
                return Err(TypeError::ScopeWidening {
                    record: rec.as_canonical(),
                });
            }
            narrowed.insert(rec);
        }
        Ok(Self {
            task_id: self.task_id.clone(),
            records: narrowed,
        })
    }
}
