//! Strict JSON parsing and RFC 8785 canonical JSON for Nexus TatarusGate.
//!
//! This crate is the one place where JSON from outside is read, and the one
//! place where the bytes that are hashed and signed are written. Two parsers
//! that read the same bytes differently are a vulnerability in a gateway: the
//! policy engine would decide on one request and the backend would run another.
//! So [`parse`] refuses everything on which parsers are known to differ
//! (duplicate member names, a byte order mark, a second value after the first,
//! invalid UTF-8, lone surrogates, numbers from 2^53 up that mean more than
//! the double they read as, numbers a double cannot hold at all) and enforces
//! size, depth and value-count limits while it reads.
//!
//! - [`parse`] and [`Limits`] read untrusted text into a [`Value`].
//! - [`to_canonical_bytes`] writes the RFC 8785 form of a [`Value`].
//! - [`to_value`], [`from_value`], [`canonical_bytes_of`] and [`parse_as`]
//!   connect Rust types to that model. A signed document is read with
//!   [`parse_as`], so the same rules apply to it.
//! - [`Decimal4`] reads an amount exactly, or refuses it.
//!
//! The crate does not hash: hashing is in `tatarus-crypto`.
//!
//! Canonical bytes can be read back. RFC 8785 writes an integral double from
//! 2^53 up to 10^21 as plain digits, and [`parse`] accepts plain digits from
//! 2^53 up only when they are the canonical spelling of their double, so every
//! number written by [`to_canonical_bytes`] is accepted by [`parse`], and
//! writing what was read gives the same bytes again. A verifier that re-reads
//! the bytes it hashed therefore hashes the same bytes.
//!
//! ```
//! use tatarus_canon::{Limits, parse, to_canonical_string};
//!
//! let value = parse(br#"{"b": 2, "a": [1.0, 4.50]}"#, &Limits::DEFAULT)?;
//! assert_eq!(to_canonical_string(&value), r#"{"a":[1,4.5],"b":2}"#);
//! assert!(parse(br#"{"a": 1, "a": 2}"#, &Limits::DEFAULT).is_err());
//! # Ok::<(), tatarus_canon::ParseError>(())
//! ```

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
mod spelling;
mod text;
mod track;
mod value;
mod visit;

pub use canonical::{to_canonical_bytes, to_canonical_string};
pub use convert::{
    canonical_bytes_of, from_serde_json, from_value, parse_as, to_serde_json, to_value,
};
pub use decimal::{Decimal4, DecimalError};
pub use error::{DecodeError, EncodeError, ParseAsError};
pub use limits::Limits;
pub use number::{Number, NumberError};
pub use object::{DuplicateKey, IntoIter, Iter, Object};
pub use parse::{ParseError, parse};
pub use value::Value;
