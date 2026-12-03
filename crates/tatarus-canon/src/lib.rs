//! Strict JSON parsing and RFC 8785 (JCS) canonicalisation.
//!
//! This crate is gate 4's foundation (spec: *Request lifecycle*, gate 4, and
//! *Tool, MCP, A2A and model mediation*, "authorized == forwarded"). Every
//! digest TatarusGate computes — tool pins, the approval digest `H`, receipt
//! hashes, dispatch-intent request digests — is SHA-256 over the canonical
//! bytes this crate produces, and the gateway forwards those same bytes to the
//! backend. If two components could read one request differently, an attacker
//! could get one reading authorised and the other executed (a parser
//! differential). The parser therefore refuses every input that has more than
//! one reasonable reading instead of picking one:
//!
//! * duplicate object member names (RFC 8259 leaves the behaviour undefined);
//! * byte-order marks, invalid UTF-8, lone UTF-16 surrogates in `\u` escapes;
//! * unescaped control characters, trailing data, non-JSON number grammar;
//! * integer literals outside ±(2^53 − 1), which an IEEE-754 reader would round;
//! * non-finite numbers (`1e400`);
//! * inputs over the configured byte size or nesting depth (checked before any
//!   allocation proportional to depth, and without recursion on the parse path).
//!
//! Canonical output follows RFC 8785: no insignificant whitespace, object
//! members sorted by UTF-16 code units, ECMAScript number serialisation, and
//! minimal string escaping.
//!
//! Untrusted input must only ever be parsed with [`parse`]. The optional
//! `serde` feature converts `serde_json::Value`s that *our own code* built into
//! [`Value`]s; it is not a parser for untrusted bytes.

mod decimal;
mod number;
mod parse;
mod value;
mod write;

#[cfg(feature = "serde")]
mod serde_bridge;

pub use decimal::{Decimal4, DecimalError};
pub use number::{MAX_SAFE_INTEGER, Number, NumberError};
pub use parse::{Limits, ParseError, ParseErrorKind, parse};
pub use value::{DuplicateKey, Object, Value};
pub use write::{CanonicalError, canonical_bytes, canonical_string};

#[cfg(feature = "serde")]
pub use serde_bridge::{FromSerdeError, from_serde};

/// Parses untrusted bytes under `limits` and returns their RFC 8785 form.
///
/// # Errors
/// Any [`ParseError`]; see the crate documentation for what is refused.
pub fn canonicalize(input: &[u8], limits: &Limits) -> Result<Vec<u8>, ParseError> {
    let value = parse(input, limits)?;
    // A parsed value only contains finite numbers, so serialisation cannot fail.
    canonical_bytes(&value).map_err(|_| ParseError::internal())
}
