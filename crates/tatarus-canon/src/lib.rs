//! Strict JSON parsing and RFC 8785 canonical JSON for Nexus TatarusGate.

mod canonical;
mod convert;
mod decimal;
mod error;
mod limits;
mod number;
mod object;
mod order;
mod parse;
mod ser;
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
pub use convert::{canonical_bytes_of, from_serde_json, from_value, parse_as, to_serde_json, to_value};
pub use decimal::{Decimal4, DecimalError};
pub use error::{DecodeError, EncodeError, ParseAsError};
