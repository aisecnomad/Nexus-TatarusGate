//! The fixed contract between the adapter and OpenFGA.
//!
//! # Request
//!
//! `POST /stores/<store id>/batch-check` with `Content-Type:
//! application/json` and the body
//!
//! ```json
//! {"authorization_model_id":"<model id>",
//!  "checks":[
//!   {"correlation_id":"relationship",
//!    "tuple_key":{"object":"customer:cust_42","relation":"viewer","user":"user:usr_3f9a1c2b7d4e5f60"}},
//!   {"correlation_id":"task-scope",
//!    "tuple_key":{"object":"task:t-1","relation":"record","user":"customer:cust_42"}}],
//!  "consistency":"HIGHER_CONSISTENCY"}
//! ```
//!
//! The first check asks whether the subject has the relation to the record.
//! The second asks whether the record is in the record set of the task: the
//! record is the user of the relation [`Mapping::task_relation`] on the
//! object `<task type>:<task id>`.
//!
//! A person is the user `<user type>:<handle>`. A service is
//! `<service type>:<trust domain><path>`, its SPIFFE ID without the scheme,
//! for example `service:prod.example/ns/finance/sa/refund-bot`.
//!
//! # Answer
//!
//! ```json
//! {"result":{"relationship":{"allowed":true},"task-scope":{"allowed":false}}}
//! ```
//!
//! Everything else is an answer that cannot be used:
//!
//! - a body that is not JSON, repeats a member, or has a member this version
//!   does not know;
//! - a result for a question that was not asked, or no result for one that
//!   was;
//! - a result with no `allowed`, or with both `allowed` and an error: a
//!   missing boolean is never read as `true` or as `false`;
//! - a result that is an error. OpenFGA answers a question it finds invalid
//!   (a relation the record's type does not define, a type the model does
//!   not have) with an `input_error`, and that is a fault of the model or of
//!   the route's configuration, so the call is refused and the fault is not
//!   hidden as "no relationship". Two errors have a meaning of their own:
//!   the input error `authorization_model_resolution_too_complex` is
//!   OpenFGA's limit on how deep a relationship is resolved, and an
//!   `internal_error` is a store that could not answer;
//! - a member that is `null`.

use serde::Serialize;
use tatarus_canon::{Limits, Value, canonical_bytes_of, parse};
use tatarus_core::Subject;
use tatarus_relationship::{RecordRef, Relation, StoreError, StoreId, TaskId};

/// The largest answer body. An answer of the contract is under 100 bytes;
/// one that carries two error messages can reach a few hundred.
pub const MAX_REPLY_BYTES: usize = 8192;

/// An answer in which both questions are errors with a message has 19
/// values and member names, four levels deep.
const REPLY_LIMITS: Limits = Limits::new(MAX_REPLY_BYTES, 5, 32);
const RELATIONSHIP: &str = "relationship";
const TASK_SCOPE: &str = "task-scope";
const ID_LEN: usize = 26;
const MAX_TYPE_BYTES: usize = 63;

/// The id is not one OpenFGA gives a store or a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an OpenFGA id is 26 characters of 0-9 and A-Z without I, L, O and U")]
pub struct InvalidModelId;

/// Whether `id` has the shape of the ids OpenFGA issues: a ULID in upper
/// case. OpenFGA refuses any other, and the shape leaves nothing that could
/// change the meaning of a request path.
pub(crate) fn is_openfga_id(id: &str) -> bool {
    id.len() == ID_LEN
        && id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'))
}

/// The id of the authorization model every check is evaluated under.
///
/// The model is pinned: OpenFGA evaluates a check under the newest model of
/// the store when none is named, so a model written to the store would take
/// effect at once. With the id pinned, a new model takes effect when the
/// configuration names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelId(String);

impl ModelId {
    /// Checks `id`.
    ///
    /// # Errors
    /// Returns [`InvalidModelId`] unless `id` has the shape of an OpenFGA id.
    pub fn parse(id: &str) -> Result<Self, InvalidModelId> {
        if is_openfga_id(id) {
            Ok(Self(id.to_owned()))
        } else {
            Err(InvalidModelId)
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name is not one this adapter uses for a type of the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a type name is a lower-case letter followed by up to 62 lower-case letters, digits, hyphens and underscores"
)]
pub struct InvalidTypeName;

/// The name of a type of the authorization model, such as `user` or `task`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeName(String);

impl TypeName {
    /// Checks `name`.
    ///
    /// # Errors
    /// Returns [`InvalidTypeName`] unless `name` is a lower-case letter
    /// followed by up to 62 lower-case letters, digits, hyphens and
    /// underscores. OpenFGA allows more; this leaves out everything that
    /// has a meaning in a tuple (`:`, `#`, `@`, `*`).
    pub fn parse(name: &str) -> Result<Self, InvalidTypeName> {
        let mut bytes = name.bytes();
        let valid = name.len() <= MAX_TYPE_BYTES
            && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
            && bytes
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(InvalidTypeName)
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How the gateway's names are written as OpenFGA users and objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The type of a person: `user` gives `user:usr_3f9a1c2b7d4e5f60`.
    pub user_type: TypeName,
    /// The type of a service: `service` gives
    /// `service:prod.example/ns/finance/sa/refund-bot`.
    pub service_type: TypeName,
    /// The type of a task: `task` gives the object `task:<task id>`.
    pub task_type: TypeName,
    /// The relation of a task whose users are the records in its record set.
    pub task_relation: Relation,
}

impl Mapping {
    /// The mapping of the examples: the types `user`, `service` and `task`,
    /// and the relation `record`.
    ///
    /// # Errors
    /// Does not fail: the four names are valid. The result is a `Result`
    /// because the names are checked like any others.
    pub fn standard() -> Result<Self, InvalidTypeName> {
        Ok(Self {
            user_type: TypeName::parse("user")?,
            service_type: TypeName::parse("service")?,
            task_type: TypeName::parse("task")?,
            task_relation: Relation::parse("record").map_err(|_| InvalidTypeName)?,
        })
    }
}

/// The store, the model and the mapping of one adapter: what turns a
/// question into a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    store_id: StoreId,
    model_id: ModelId,
    mapping: Mapping,
}

#[derive(Serialize)]
struct BatchCheck<'a> {
    authorization_model_id: &'a str,
    checks: [Check<'a>; 2],
    consistency: &'static str,
}

#[derive(Serialize)]
struct Check<'a> {
    correlation_id: &'static str,
    tuple_key: TupleKey<'a>,
}

#[derive(Serialize)]
struct TupleKey<'a> {
    user: &'a str,
    relation: &'a str,
    object: &'a str,
}

impl Contract {
    /// A contract for the store `store_id`.
    ///
    /// # Errors
    /// Returns [`InvalidModelId`] when `store_id` does not have the shape of
    /// an OpenFGA id.
    pub fn new(
        store_id: StoreId,
        model_id: ModelId,
        mapping: Mapping,
    ) -> Result<Self, InvalidModelId> {
        if !is_openfga_id(store_id.as_str()) {
            return Err(InvalidModelId);
        }
        Ok(Self {
            store_id,
            model_id,
            mapping,
        })
    }

    /// The store every check is asked of, whatever a query names. Choose the
    /// adapter by it, and bind the Gate 5 adapter to it with
    /// `RelationshipAdapter::bind_scope`.
    #[must_use]
    pub const fn store_id(&self) -> &StoreId {
        &self.store_id
    }

    /// The pinned model.
    #[must_use]
    pub const fn model_id(&self) -> &ModelId {
        &self.model_id
    }

    /// The request path of a batch check.
    #[must_use]
    pub fn check_path(&self) -> String {
        format!("/stores/{}/batch-check", self.store_id.as_str())
    }

    /// The request path that reads the pinned model.
    #[must_use]
    pub fn model_path(&self) -> String {
        format!(
            "/stores/{}/authorization-models/{}",
            self.store_id.as_str(),
            self.model_id.as_str()
        )
    }

    /// The OpenFGA user a subject is.
    #[must_use]
    pub fn user_of(&self, subject: &Subject) -> String {
        match subject {
            Subject::User(handle) => {
                format!("{}:{}", self.mapping.user_type.as_str(), handle.as_str())
            }
            Subject::Service(id) => {
                let id = id.as_str();
                format!(
                    "{}:{}",
                    self.mapping.service_type.as_str(),
                    id.strip_prefix("spiffe://").unwrap_or(id)
                )
            }
        }
    }

    /// The body of the batch check that asks both questions.
    ///
    /// # Errors
    /// Returns [`StoreError::MalformedReply`] when a name cannot be written
    /// as an OpenFGA user or object. The gateway's own types rule that out;
    /// if it happens nothing is sent, and the call is refused.
    pub fn request(
        &self,
        subject: &Subject,
        relation: &Relation,
        record: &RecordRef,
        task_id: &TaskId,
    ) -> Result<Vec<u8>, StoreError> {
        let user = self.user_of(subject);
        let record = record.as_canonical();
        let task = format!("{}:{}", self.mapping.task_type.as_str(), task_id.as_str());
        if ![&user, &record, &task]
            .into_iter()
            .all(|name| is_one_object(name))
        {
            return Err(StoreError::MalformedReply);
        }
        canonical_bytes_of(&BatchCheck {
            authorization_model_id: self.model_id.as_str(),
            checks: [
                Check {
                    correlation_id: RELATIONSHIP,
                    tuple_key: TupleKey {
                        user: &user,
                        relation: relation.as_str(),
                        object: &record,
                    },
                },
                Check {
                    correlation_id: TASK_SCOPE,
                    tuple_key: TupleKey {
                        user: &record,
                        relation: self.mapping.task_relation.as_str(),
                        object: &task,
                    },
                },
            ],
            consistency: "HIGHER_CONSISTENCY",
        })
        .map_err(|_| StoreError::MalformedReply)
    }
}

/// Whether `name` is `<type>:<id>` for exactly one object: one colon, and
/// none of the characters that make a tuple name a set of users (`#`), a
/// condition (`@`), every user of a type (`*`), or more than one field
/// (white space and control characters).
fn is_one_object(name: &str) -> bool {
    name.split_once(':')
        .is_some_and(|(kind, id)| !kind.is_empty() && !id.is_empty() && !id.contains(':'))
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'@' | b'*'))
}

/// The input error OpenFGA reports when a check ran into its limit on how
/// deep a relationship may be resolved.
const TOO_COMPLEX: &str = "authorization_model_resolution_too_complex";

/// The members of `object`, if it has no member that is not in `known`.
///
/// The answer is read from the parsed document by hand and not through
/// derived deserializers: those also accept an array in place of an object,
/// with the members in the order they are declared, and `[true]` is not an
/// answer of the contract.
fn members_of<'a, const N: usize>(
    value: &'a Value,
    known: [&str; N],
) -> Result<[Option<&'a Value>; N], StoreError> {
    let object = value.as_object().ok_or(StoreError::MalformedReply)?;
    let found = known.map(|name| object.get(name));
    // The parser refused a repeated member, so the count is of distinct ones.
    if found.iter().flatten().count() != object.len() {
        return Err(StoreError::MalformedReply);
    }
    Ok(found)
}

/// An optional member that is a string. A member that is `null`, or any
/// other value, is not one that is absent.
fn string_of(member: Option<&Value>) -> Result<Option<&str>, StoreError> {
    member
        .map(|value| value.as_str().ok_or(StoreError::MalformedReply))
        .transpose()
}

/// Reads the body of a `200` answer to a batch check: whether the subject
/// has the relationship, and whether the record is in the task's record set.
///
/// # Errors
/// Returns [`StoreError::Unavailable`] for an internal error unless the
/// other item denies the check. Returns [`StoreError::TraversalLimitExceeded`] when it
/// reports that a question ran into its resolution limit, and
/// [`StoreError::MalformedReply`] for every other body that is not an
/// answer of the [contract](self).
pub fn read_reply(body: &[u8]) -> Result<(bool, bool), StoreError> {
    let document = parse(body, &REPLY_LIMITS).map_err(|_| StoreError::MalformedReply)?;
    let [Some(result)] = members_of(&document, ["result"])? else {
        return Err(StoreError::MalformedReply);
    };
    // Exactly the two questions that were asked.
    let [Some(relationship), Some(task_scope)] = members_of(result, [RELATIONSHIP, TASK_SCOPE])?
    else {
        return Err(StoreError::MalformedReply);
    };
    // Both are read before either is used. Of two failures the one that
    // says the store is down loses: that one alone may be answered from the
    // adapter's cache, for a read-only tool, and an answer that cannot be
    // used must not be.
    match (answer_of(relationship), answer_of(task_scope)) {
        (Ok(relationship), Ok(task_scope)) => Ok((relationship, task_scope)),
        // An explicit negative invalidates any cached affirmative even if
        // the other check failed. The port needs both booleans for a complete
        // decision, so report the incomplete decision without guessing one.
        (Ok(false), Err(StoreError::Unavailable))
        | (Err(StoreError::Unavailable), Ok(false))
        | (Err(StoreError::MalformedReply), _)
        | (_, Err(StoreError::MalformedReply)) => Err(StoreError::MalformedReply),
        (Err(StoreError::TraversalLimitExceeded), _)
        | (_, Err(StoreError::TraversalLimitExceeded)) => Err(StoreError::TraversalLimitExceeded),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// The answer to one question: a boolean, or an error, and never both.
fn answer_of(outcome: &Value) -> Result<bool, StoreError> {
    match members_of(outcome, ["allowed", "error"])? {
        [Some(allowed), None] => allowed.as_bool().ok_or(StoreError::MalformedReply),
        [None, Some(error)] => {
            let [input, internal, message] =
                members_of(error, ["input_error", "internal_error", "message"])?;
            string_of(message)?;
            match (string_of(input)?, string_of(internal)?) {
                (Some(TOO_COMPLEX), None) => Err(StoreError::TraversalLimitExceeded),
                (None, Some(_)) => Err(StoreError::Unavailable),
                // An input error is a fault of the question, and an error
                // that is both kinds, or neither, is not one OpenFGA writes.
                _ => Err(StoreError::MalformedReply),
            }
        }
        _ => Err(StoreError::MalformedReply),
    }
}
