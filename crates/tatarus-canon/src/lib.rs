//! Strict JSON parsing and RFC 8785 canonical JSON for Nexus TatarusGate.

mod canonical;
mod limits;
mod number;
mod object;
mod order;
mod parse;
mod text;
mod track;
mod value;
mod visit;

pub use canonical::{to_canonical_bytes, to_canonical_string};
pub use limits::Limits;
pub use number::{Number, NumberError};
pub use object::{DuplicateKey, IntoIter, Iter, Object};
pub use parse::{ParseError, parse};
pub use value::Value;
