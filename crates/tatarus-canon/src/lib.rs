//! Strict JSON parsing and RFC 8785 canonical JSON for Nexus TatarusGate.
//!
//! This crate is the one place where JSON from outside is read, and the one
//! place where the bytes that are hashed and signed are written. Two parsers
//! that read the same bytes differently are a vulnerability in a gateway: the
//! policy engine would decide on one request and the backend would run another.
//! So [`parse`] refuses everything on which parsers are known to differ
//! (duplicate member names, a byte order mark, a second value after the first,
//! invalid UTF-8, lone surrogates, every number from 2^53 up to 10^21, numbers
//! of 10^21 or more that mean more than the double they read as, numbers a
//! double cannot hold at all) and enforces
//! size, depth and value-count limits while it reads.
//!
//! What a parser cannot refuse is what a reader does with names after the
//! parse. Member names are compared exactly here, so `PATH` and `path` are two
//! members, and a reader that matches names ignoring case (Go's
//! `encoding/json` into a struct is one) binds both to one field. The crate
//! that knows which names matter, `tatarus-schema`, refuses a member that such
//! a reader would take for a declared name.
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
//! Canonical bytes of an accepted document can be read back. [`parse`] refuses
//! every number from 2^53 up to 10^21 in magnitude however it is written
//! (decision V9, `Range`), because RFC 8785 writes such a number as plain
//! digits, and plain digits at that size are the spelling on which readers
//! differ. From 10^21 up the canonical spelling has an exponent, and [`parse`]
//! accepts a number there only when the canonical spelling says exactly what
//! was written. So every number [`parse`] accepts is written by
//! [`to_canonical_bytes`] in a form [`parse`] accepts again, and writing what
//! was read gives the same bytes. A verifier that re-reads the bytes it hashed
//! therefore hashes the same bytes. Both [`to_value`] and [`from_serde_json`]
//! refuse a double in that range ([`EncodeError::IntegerOutOfRange`]) for the
//! same reason. The one exception is a [`Value`] built in code with
//! [`Number::from_f64`] from a double in that range: [`to_canonical_bytes`]
//! writes it as the RFC says, and [`parse`] refuses what it wrote.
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
