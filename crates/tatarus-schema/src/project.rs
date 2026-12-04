//! The typed record that policy reads.

use std::fmt;

use serde_json::{Map, Value as Json, json};
use tatarus_canon::{Decimal4, Object, Value};

use crate::error::ProjectionError;
use crate::model::CompiledSchema;
use crate::policy::PolicyType;
use crate::text::{Seg, pointer_for_message};
use crate::validate::validate;

/// The arguments of a call, as policy reads them: `context.input`.
///
/// The JSON form is the one Cedar reads for a context: a `Long` is a JSON
/// integer, a `String` a string, a `Bool` a boolean, a set an array, a record
/// an object, and a decimal an extension value,
/// `{"__extn": {"fn": "decimal", "arg": "500.5000"}}`.
///
/// A value of this type can only be made by [`project`], so the code that
/// hands it to policy cannot have skipped validation. It holds only the
/// properties that the schema lets policy read (see
/// [`policy_type`](crate::policy_type)), in the types that were declared.
#[derive(Clone, PartialEq)]
pub struct PolicyInput(Json);

impl PolicyInput {
    /// The record in the JSON form Cedar reads. It is always an object.
    #[must_use]
    pub const fn as_json(&self) -> &Json {
        &self.0
    }

    /// The record in the JSON form Cedar reads, by value.
    #[must_use]
    pub fn into_json(self) -> Json {
        self.0
    }
}

/// Shows the names of the attributes and never a value: arguments can be
/// secrets or personal data, and a `{:?}` of a request is easy to log. The
/// names come from the schema, not from the caller.
impl fmt::Debug for PolicyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = match &self.0 {
            Json::Object(map) => map.keys().map(String::as_str).collect(),
            Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) | Json::Array(_) => {
                Vec::new()
            }
        };
        f.debug_struct("PolicyInput")
            .field("attributes", &names)
            .finish_non_exhaustive()
    }
}

/// Builds the record that policy reads from the arguments of a call.
///
/// The arguments are validated first, whatever the caller has done before, so
/// that no value reaches policy that the schema refuses, and so that the
/// types promised in [`policy_type`](crate::policy_type) hold for every value
/// in the result. Gate 4 validates for the sake of its own error report, and
/// the second pass is the price of a function that cannot be misused.
///
/// What the result holds:
///
/// - Only the properties that policy can read. Opaque properties, and
///   members that the schema does not declare, are left out: Cedar refuses a
///   record with an attribute its schema does not declare.
/// - A property that is absent and a property that is `null` are both absent.
///   A policy has to use `has` before it reads an optional attribute.
/// - A number that policy reads as a decimal is converted exactly, to four
///   fractional digits (`500.50` becomes `500.5000`). A number that does not
///   convert exactly, such as `0.12345`, is an error and is never rounded.
/// - An integer outside the range of a JSON number that is exact (beyond
///   2^53 - 1 in magnitude) is an error, which is narrower than Cedar's
///   64-bit `Long` on purpose: a double above 2^53 stands for many integers.
/// - An array becomes a Cedar set, which loses the order and the duplicates.
///
/// # What it returns when it cannot decide
///
/// An error, and the caller refuses the call ([`ProjectionError::reason`]).
/// Policy is never given a value that was approximated or guessed.
///
/// # Errors
///
/// [`ProjectionError`].
pub fn project(schema: &CompiledSchema, arguments: &Value) -> Result<PolicyInput, ProjectionError> {
    validate(schema, arguments)?;
    let Value::Object(object) = arguments else {
        return Err(ProjectionError::NotAnObject);
    };
    let PolicyType::Record(fields) = &schema.policy else {
        return Err(ProjectionError::TypeMismatch {
            pointer: String::new(),
        });
    };
    let mut path = Vec::new();
    let record = project_record(fields, object, &mut path)?;
    Ok(PolicyInput(Json::Object(record)))
}

type Fields = [(String, PolicyType, bool)];

fn project_record<'f>(
    fields: &'f Fields,
    object: &Object,
    path: &mut Vec<Seg<'f>>,
) -> Result<Map<String, Json>, ProjectionError> {
    let mut record = Map::new();
    for (name, ty, required) in fields {
        path.push(Seg::Key(name));
        let present = object.get(name).filter(|value| !value.is_null());
        match present {
            Some(value) => {
                record.insert(name.clone(), project_value(ty, value, path)?);
            }
            // Validation guarantees a required property that cannot be null is
            // there. The check is repeated because Cedar would reject the
            // record later, and the refusal belongs here.
            None if *required => return Err(mismatch(path)),
            None => {}
        }
        path.pop();
    }
    Ok(record)
}

fn project_value<'f>(
    ty: &'f PolicyType,
    value: &Value,
    path: &mut Vec<Seg<'f>>,
) -> Result<Json, ProjectionError> {
    match (ty, value) {
        (PolicyType::String, Value::String(text)) => Ok(Json::String(text.clone())),
        (PolicyType::Bool, Value::Bool(flag)) => Ok(Json::Bool(*flag)),
        (PolicyType::Long, Value::Number(number)) => match number.as_i64() {
            Some(integer) => Ok(Json::from(integer)),
            // A number with no exact `i64` is a double: a fraction, which
            // validation has refused for `integer`, or an integer beyond the
            // range in which a double names one integer.
            None if number.as_f64().fract() == 0.0 => Err(ProjectionError::LongOutOfRange {
                pointer: pointer_for_message(path),
            }),
            None => Err(mismatch(path)),
        },
        (PolicyType::Decimal, Value::Number(number)) => match Decimal4::from_number(number) {
            Ok(decimal) => Ok(json!({ "__extn": { "fn": "decimal", "arg": decimal.to_string() } })),
            Err(source) => Err(ProjectionError::Decimal {
                pointer: pointer_for_message(path),
                source,
            }),
        },
        (PolicyType::Set(element), Value::Array(items)) => {
            let mut projected = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                path.push(Seg::Index(index));
                projected.push(project_value(element, item, path)?);
                path.pop();
            }
            Ok(Json::Array(projected))
        }
        (PolicyType::Record(fields), Value::Object(object)) => {
            Ok(Json::Object(project_record(fields, object, path)?))
        }
        // The value does not have the kind the type promises. The match lists
        // the types so that a new one forces a decision here.
        (
            PolicyType::String
            | PolicyType::Bool
            | PolicyType::Long
            | PolicyType::Decimal
            | PolicyType::Set(_)
            | PolicyType::Record(_),
            _,
        ) => Err(mismatch(path)),
    }
}

fn mismatch(path: &[Seg<'_>]) -> ProjectionError {
    ProjectionError::TypeMismatch {
        pointer: pointer_for_message(path),
    }
}
