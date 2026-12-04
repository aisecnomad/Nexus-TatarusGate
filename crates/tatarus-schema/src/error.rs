//! The errors of this crate.
//!
//! None of them carries a value from the instance. A schema is reviewed by a
//! person, so a schema error may name the keyword and the place that broke
//! the rules. A violation is logged for every refused call, and the arguments
//! of a call can be secrets or personal data, so a violation names the place
//! and the keyword and nothing else.

use std::fmt;

use tatarus_canon::DecimalError;
use tatarus_core::Reason;

use crate::text::excerpt;

/// Why a schema cannot be compiled.
///
/// Every variant is a refusal. A tool whose schema does not compile cannot be
/// registered, so a reviewer sees the problem when the tool is added and not
/// when a call arrives. Text that comes from the schema (a keyword, a
/// pointer) is escaped and cut to a fixed length, so a message is safe to log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The canonical JSON form of the schema is larger than the limit.
    #[error("the schema is larger than {max} bytes of canonical JSON")]
    TooLarge {
        /// The limit that applied.
        max: usize,
    },
    /// The schema, or a value inside it, is nested deeper than the limit.
    #[error("the schema is nested more than {max} levels deep")]
    TooDeep {
        /// The limit that applied.
        max: usize,
    },
    /// The schema has more subschemas than the limit.
    #[error("the schema has more than {max} subschemas")]
    TooManySubschemas {
        /// The limit that applied.
        max: usize,
    },
    /// The schema uses a keyword that this validator deliberately does not
    /// implement. In JSON Schema an unknown keyword is silently an
    /// annotation, and for a gate a constraint that is ignored is a
    /// constraint that is not enforced, so the schema is refused instead.
    #[error("the keyword `{keyword}` at `{pointer}` is not supported")]
    UnsupportedKeyword {
        /// The keyword, escaped and cut to a fixed length.
        keyword: String,
        /// The JSON Pointer of the subschema that uses it.
        pointer: String,
    },
    /// The schema uses a member that is not a keyword of the supported subset
    /// and is not a keyword this validator knows by name either. A misspelt
    /// keyword lands here.
    #[error("the member `{keyword}` at `{pointer}` is not a keyword of the supported subset")]
    UnknownKeyword {
        /// The member name, escaped and cut to a fixed length.
        keyword: String,
        /// The JSON Pointer of the subschema that uses it.
        pointer: String,
    },
    /// The value of a supported keyword is not allowed for it.
    #[error("the value of `{keyword}` at `{pointer}` is not valid")]
    InvalidKeyword {
        /// The keyword.
        keyword: &'static str,
        /// The JSON Pointer of the subschema that uses it.
        pointer: String,
    },
    /// A value is where a schema belongs and is neither an object nor a
    /// boolean.
    #[error("the value at `{pointer}` is not a schema")]
    NotASchema {
        /// The JSON Pointer of the value.
        pointer: String,
    },
    /// `$schema` does not name Draft 2020-12 or Draft-07, or it is not at the
    /// root of the schema.
    #[error("the `$schema` at `{pointer}` does not name Draft 2020-12 or Draft-07 at the root")]
    UnsupportedDialect {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// A `$ref` is not one of `#`, `#/$defs/<name>` and
    /// `#/definitions/<name>`.
    #[error("the `$ref` at `{pointer}` is not a local reference this validator resolves")]
    UnsupportedRef {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// A `$ref` names a definition that does not exist.
    #[error("the `$ref` at `{pointer}` names a definition that does not exist")]
    UnresolvedRef {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// `multipleOf` is not a positive integer. Only integer divisors are
    /// supported, because a divisor such as 0.1 cannot be decided exactly on
    /// doubles.
    #[error(
        "the `multipleOf` at `{pointer}` is not a positive integer, the only divisor supported"
    )]
    UnsupportedMultipleOf {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// The array form of `items`, which means "one schema per position" in
    /// Draft-07 and is not valid in Draft 2020-12.
    #[error("the array form of `items` at `{pointer}` is refused under Draft-07")]
    Draft07ArrayItems {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// A `$ref` next to constraint keywords. Draft-07 ignores the siblings and
    /// Draft 2020-12 applies them, so the schema has two meanings.
    #[error("the `$ref` at `{pointer}` has sibling constraints, which Draft-07 ignores")]
    Draft07RefSiblings {
        /// The JSON Pointer of the subschema that holds it.
        pointer: String,
    },
    /// The record that policy reads, derived from the schema, would list more
    /// properties than the limit on subschemas. A definition that many
    /// properties refer to counts at every property, so a small schema can ask
    /// for a record far larger than itself.
    #[error("the record that policy reads would have more than {max} properties")]
    PolicyTypeTooLarge {
        /// The limit that applied.
        max: usize,
    },
    /// An object schema declares two names that differ only by case, or by
    /// characters that fold to the same letters, such as `ſ` and the Kelvin
    /// sign. A reader that ignores case takes them for one name, so policy
    /// would read two arguments where the tool server binds one.
    #[error(
        "the object schema at `{pointer}` declares `{first}` and `{second}`, which a reader that ignores case takes for one name"
    )]
    AmbiguousPropertyNames {
        /// The JSON Pointer of the object schema.
        pointer: String,
        /// One of the two names, escaped and cut to a fixed length.
        first: String,
        /// The other, escaped and cut to a fixed length.
        second: String,
    },
    /// A chain of subschemas that apply to one value leads back to itself. A
    /// schema that is only a `$ref` to itself, or `allOf` through itself, is
    /// the simplest case. Validation would not end.
    #[error(
        "the subschema at `{pointer}` refers back to itself without reading any part of the instance"
    )]
    ReferenceCycle {
        /// The JSON Pointer of a subschema on the cycle.
        pointer: String,
    },
    /// More `$ref` hops in a row, for one value, than the limit.
    #[error("more than {max} `$ref` hops in a row, for one value, from `{pointer}`")]
    ReferenceChainTooLong {
        /// The JSON Pointer of the subschema the chain starts at.
        pointer: String,
        /// The limit that applied.
        max: usize,
    },
    /// Subschemas that apply to one value are chained deeper than the limit.
    #[error("subschemas that apply to one value are chained more than {max} deep from `{pointer}`")]
    ChainTooDeep {
        /// The JSON Pointer of the subschema the chain starts at.
        pointer: String,
        /// The limit that applied.
        max: usize,
    },
}

impl SchemaError {
    /// The reason to give a caller or a registrar: a tool whose schema does
    /// not compile is not available.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        Reason::ToolUnavailable
    }
}

/// The keyword that an instance broke.
///
/// A keyword names the rule and nothing about the value. Where a keyword
/// applies a subschema to a part of the instance (`properties`, `items`,
/// `allOf`), the violation is that of the subschema, at the part's pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    /// `type`.
    Type,
    /// `enum`.
    Enum,
    /// `const`.
    Const,
    /// `required`: an object lacks a member.
    Required,
    /// `additionalProperties`: a member that no `properties` entry names, and
    /// that the subschema (or `false`) refuses.
    AdditionalProperties,
    /// `minProperties`.
    MinProperties,
    /// `maxProperties`.
    MaxProperties,
    /// `minItems`.
    MinItems,
    /// `maxItems`.
    MaxItems,
    /// `uniqueItems`.
    UniqueItems,
    /// `minLength`.
    MinLength,
    /// `maxLength`.
    MaxLength,
    /// `minimum`.
    Minimum,
    /// `maximum`.
    Maximum,
    /// `exclusiveMinimum`.
    ExclusiveMinimum,
    /// `exclusiveMaximum`.
    ExclusiveMaximum,
    /// `multipleOf`.
    MultipleOf,
    /// `anyOf`: no branch matched.
    AnyOf,
    /// `oneOf`: not exactly one branch matched.
    OneOf,
    /// `not`: the subschema matched.
    Not,
    /// The schema `false`, which no value satisfies.
    FalseSchema,
    /// Not a JSON Schema keyword: a member whose name no `properties` or
    /// `required` entry gives exactly, and that a reader which ignores case
    /// would take for a declared name. Go's `encoding/json` is one such reader.
    /// Policy reads a declared argument by its exact name, so the member would
    /// reach the tool server and never policy. `additionalProperties` does not
    /// matter: the member is refused whether the schema is open or closed. Nor
    /// does the branch: the member is refused wherever a subschema that
    /// declares the name is evaluated, inside `not`, `anyOf` and `oneOf` and in
    /// a branch that is not taken.
    AliasedName,
    /// Not a JSON Schema keyword: the instance is nested deeper than this
    /// crate evaluates, which only a value built by hand can be.
    InstanceTooDeep,
    /// Not a JSON Schema keyword: validation made as many evaluations of a
    /// subschema against a value, or spent as much on comparing values for
    /// `enum`, `const` and `uniqueItems`, as its bounds allow and stopped. The
    /// answer is a refusal, because nothing was decided.
    WorkLimit,
}

impl Keyword {
    /// The keyword as the schema writes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::Enum => "enum",
            Self::Const => "const",
            Self::Required => "required",
            Self::AdditionalProperties => "additionalProperties",
            Self::MinProperties => "minProperties",
            Self::MaxProperties => "maxProperties",
            Self::MinItems => "minItems",
            Self::MaxItems => "maxItems",
            Self::UniqueItems => "uniqueItems",
            Self::MinLength => "minLength",
            Self::MaxLength => "maxLength",
            Self::Minimum => "minimum",
            Self::Maximum => "maximum",
            Self::ExclusiveMinimum => "exclusiveMinimum",
            Self::ExclusiveMaximum => "exclusiveMaximum",
            Self::MultipleOf => "multipleOf",
            Self::AnyOf => "anyOf",
            Self::OneOf => "oneOf",
            Self::Not => "not",
            Self::FalseSchema => "false",
            Self::AliasedName => "aliasedName",
            Self::InstanceTooDeep => "depth",
            Self::WorkLimit => "work",
        }
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One rule that the instance broke.
///
/// There is no field for the instance's value, on purpose: arguments can be
/// secrets or personal data, and violations are logged. The pointer does
/// name members of the instance, and member names are caller text, so it is
/// cut to 256 bytes and printed escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The JSON Pointer (RFC 6901) of the part of the instance that broke the
    /// rule: the empty string for the whole instance. Cut to 256 bytes.
    pub pointer: String,
    /// The rule.
    pub keyword: Keyword,
}

/// The rules that an instance broke: never empty, and bounded by
/// [`Limits::max_errors`](crate::Limits::max_errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violations {
    pub(crate) items: Vec<Violation>,
    pub(crate) truncated: bool,
}

impl Violations {
    /// The violations, in the order they were found.
    #[must_use]
    pub fn as_slice(&self) -> &[Violation] {
        &self.items
    }

    /// Iterates over the violations.
    pub fn iter(&self) -> std::slice::Iter<'_, Violation> {
        self.items.iter()
    }

    /// How many violations are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the list is empty. It never is: validation reports success as
    /// `Ok`, not as an empty list.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Whether validation stopped at the limit, so that more rules may have
    /// been broken than are listed.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// The reason to give the caller.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        Reason::InvalidArguments
    }
}

impl<'a> IntoIterator for &'a Violations {
    type Item = &'a Violation;
    type IntoIter = std::slice::Iter<'a, Violation>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

impl fmt::Display for Violations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the arguments do not satisfy the schema ({} violation{}{})",
            self.items.len(),
            if self.items.len() == 1 { "" } else { "s" },
            if self.truncated { ", list cut" } else { "" }
        )?;
        for (position, violation) in self.items.iter().enumerate() {
            f.write_str(if position == 0 { ": " } else { ", " })?;
            write!(f, "`{}` {}", excerpt(&violation.pointer), violation.keyword)?;
        }
        Ok(())
    }
}

impl std::error::Error for Violations {}

/// Why arguments could not be projected into the record that policy reads.
///
/// Every variant is a refusal of the call. A value that cannot be given to
/// policy exactly is never given to it in an approximate form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProjectionError {
    /// The arguments do not satisfy the schema.
    #[error(transparent)]
    Invalid(#[from] Violations),
    /// The arguments are not a JSON object. A schema that does not say
    /// `"type": "object"` can accept something else.
    #[error("the arguments are not a JSON object")]
    NotAnObject,
    /// A number that policy reads as a decimal is not a decimal with at most
    /// four fractional digits and at most 15 significant digits.
    #[error("the number at `{pointer}` is not an exact decimal: {source}")]
    Decimal {
        /// The JSON Pointer of the number.
        pointer: String,
        /// Why it is not.
        source: DecimalError,
    },
    /// An integer that policy reads as a `Long` is outside the range of
    /// integers that a JSON number holds exactly.
    #[error("the integer at `{pointer}` is outside the range policy reads exactly")]
    LongOutOfRange {
        /// The JSON Pointer of the number.
        pointer: String,
    },
    /// A value that passed validation does not have the type the policy
    /// record promises. This is a defect of this crate or a schema that
    /// fooled the derivation, and it is a refusal all the same.
    #[error("the value at `{pointer}` does not have the type the policy record promises")]
    TypeMismatch {
        /// The JSON Pointer of the value.
        pointer: String,
    },
}

impl ProjectionError {
    /// The reason to give the caller. Arguments that do not fit are invalid
    /// arguments. A type mismatch after validation means that policy's input
    /// could not be computed, and an error in that computation is a deny.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::Invalid(_)
            | Self::NotAnObject
            | Self::Decimal { .. }
            | Self::LongOutOfRange { .. } => Reason::InvalidArguments,
            Self::TypeMismatch { .. } => Reason::PolicyError,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_of_violations_escapes_pointers_and_names_the_keyword() {
        let violations = Violations {
            items: vec![
                Violation {
                    pointer: "/a\nb".to_owned(),
                    keyword: Keyword::MinLength,
                },
                Violation {
                    pointer: String::new(),
                    keyword: Keyword::Required,
                },
            ],
            truncated: true,
        };
        assert_eq!(
            violations.to_string(),
            "the arguments do not satisfy the schema (2 violations, list cut): \
             `/a\\u{a}b` minLength, `` required"
        );
    }

    #[test]
    fn reasons_are_those_of_the_specification() {
        assert_eq!(
            SchemaError::TooLarge { max: 1 }.reason(),
            Reason::ToolUnavailable
        );
        assert_eq!(
            ProjectionError::NotAnObject.reason(),
            Reason::InvalidArguments
        );
        assert_eq!(
            ProjectionError::TypeMismatch {
                pointer: String::new()
            }
            .reason(),
            Reason::PolicyError
        );
    }
}
