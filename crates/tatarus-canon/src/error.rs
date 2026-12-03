//! Errors of the typed bridge.

use crate::parse::ParseError;
use crate::text::excerpt;

/// Why a Rust value could not become a [`Value`](crate::Value).
///
/// Every refusal stops a value that two JSON implementations would read
/// differently, or that has no JSON form at all. Text that comes from the
/// type being serialised is escaped and cut to a fixed length, so the message
/// is safe to log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// A float is NaN or infinite. JSON cannot write either, and a silent
    /// `null` in its place would change what a signature covers.
    #[error("a number is NaN or infinite")]
    NotFinite,
    /// An integer is beyond 2^53 - 1 in magnitude. A parser that reads
    /// numbers as doubles cannot tell it from its neighbours.
    #[error("an integer is outside the range -(2^53 - 1) to 2^53 - 1")]
    IntegerOutOfRange,
    /// A map key is not a string. JSON object names are strings, and turning
    /// another type into one is a choice the caller has to make in the type.
    #[error("a map key is not a string")]
    KeyNotString,
    /// Two members of one object have the same name, which no JSON text can
    /// say unambiguously.
    #[error("an object has two members with the same name")]
    DuplicateKey,
    /// Arrays and objects are nested deeper than this crate ever reads.
    #[error("arrays and objects are nested more than {max} deep")]
    TooDeep {
        /// The deepest nesting allowed.
        max: usize,
    },
    /// The type's own `Serialize` implementation reported an error.
    #[error("the value cannot be serialised: {0}")]
    Custom(String),
}

impl serde::ser::Error for EncodeError {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self::Custom(excerpt(&message))
    }
}

/// Why a [`Value`](crate::Value) could not become a Rust value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Arrays and objects are nested deeper than this crate ever reads. A
    /// value read by [`parse`](crate::parse) is never this deep, so this
    /// reports a value that was built by hand.
    #[error("arrays and objects are nested more than {max} deep")]
    TooDeep {
        /// The deepest nesting allowed.
        max: usize,
    },
    /// The value does not have the shape the type asks for: a missing field,
    /// a field of the wrong kind, an unknown field the type forbids. The text
    /// is the type's own message, escaped and cut to a fixed length.
    #[error("the value does not fit the type: {0}")]
    Mismatch(String),
}

impl serde::de::Error for DecodeError {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self::Mismatch(excerpt(&message))
    }
}

/// Why [`parse_as`](crate::parse_as) failed: the text was refused, or it was
/// well-formed JSON of the wrong shape.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseAsError {
    /// The strict parser refused the text.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The text is acceptable JSON, but not a value of the requested type.
    #[error(transparent)]
    Decode(#[from] DecodeError),
}
