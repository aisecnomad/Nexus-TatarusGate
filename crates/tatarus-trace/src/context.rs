//! W3C Trace Context as verified values, and what Gate 1 does with the trace
//! headers of an inbound request (`LIFE-016`, `OBS-115`).
//!
//! # What is accepted
//!
//! A `traceparent` is accepted only in version `00`: a 32-digit trace ID, a
//! 16-digit parent ID and two flag digits, in lower-case hexadecimal, with
//! neither ID all zero. A later version may add fields that this crate would
//! pass on unread, so it is treated like any other value that cannot be
//! used.
//!
//! A `tracestate` is accepted only beside a `traceparent` that was: at most
//! 32 `key=value` members with distinct keys, 512 bytes in all.
//!
//! # What is never done
//!
//! A value that is not accepted is not repaired, and no byte of it is kept:
//! the request gets a trace of its own, and what the caller sent appears in
//! no span and on no outbound request. The types here have no constructor
//! that takes an unchecked value.

use std::fmt;

use tatarus_core::TraceId;
use tatarus_crypto::random::{RandomError, random_array};

/// The most bytes of `tracestate` that are kept (W3C Trace Context, section
/// 3.3.1.5 asks for at least this many).
pub const MAX_TRACESTATE_BYTES: usize = 512;
/// The most members of `tracestate` (W3C Trace Context, section 3.3.1.1).
pub const MAX_TRACESTATE_MEMBERS: usize = 32;

const TRACEPARENT_LEN: usize = 55;

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn hex_of(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            if let Some(digit) = DIGITS.get(usize::from(nibble)) {
                text.push(char::from(*digit));
            }
        }
    }
    text
}

/// How many draws an ID may take before the random source is taken to have
/// failed. A working source gives all zeros once in 2^64 draws or fewer.
const ID_DRAWS: usize = 4;

/// A new trace ID from the system's random source. It is never all zero.
///
/// # Errors
/// Returns [`RandomError`] when the random source fails, and when it gives
/// all zeros four times running, which a working source does not.
pub fn new_trace_id() -> Result<TraceId, RandomError> {
    for _ in 0..ID_DRAWS {
        let bytes = random_array::<16>()?;
        if bytes != [0; 16]
            && let Ok(id) = TraceId::parse(&hex_of(&bytes))
        {
            return Ok(id);
        }
    }
    Err(RandomError)
}

/// The ID of one span: 16 lower-case hexadecimal digits, not all zero.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpanId([u8; 8]);

impl SpanId {
    /// A new span ID from the system's random source.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails, and when it
    /// gives all zeros four times running, which a working source does not.
    pub fn generate() -> Result<Self, RandomError> {
        for _ in 0..ID_DRAWS {
            let bytes = random_array::<8>()?;
            if bytes != [0; 8] {
                return Ok(Self(bytes));
            }
        }
        Err(RandomError)
    }

    /// Reads 16 lower-case hexadecimal digits that are not all zero.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 16 || !digits.iter().copied().all(is_lower_hex) {
            return None;
        }
        let mut bytes = [0_u8; 8];
        for (byte, pair) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        (bytes != [0; 8]).then_some(Self(bytes))
    }

    /// The 16 hexadecimal digits.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex_of(&self.0)
    }
}

impl fmt::Debug for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpanId({})", self.to_hex())
    }
}

impl fmt::Display for SpanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Why a `traceparent` was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a version 00 traceparent")]
pub struct InvalidTraceParent;

/// A `traceparent` that was checked: the trace, and the span of the sender
/// that is the parent of whatever the receiver does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceParent {
    trace_id: TraceId,
    parent_id: SpanId,
    sampled: bool,
}

impl TraceParent {
    /// Reads a `traceparent` header value.
    ///
    /// # Errors
    /// Returns [`InvalidTraceParent`] for anything that is not exactly a
    /// version `00` value: another version, another length, a digit in upper
    /// case, an ID of all zeros, white space.
    pub fn parse(value: &[u8]) -> Result<Self, InvalidTraceParent> {
        if value.len() != TRACEPARENT_LEN {
            return Err(InvalidTraceParent);
        }
        let text = std::str::from_utf8(value).map_err(|_| InvalidTraceParent)?;
        let mut parts = text.split('-');
        let (Some("00"), Some(trace), Some(parent), Some(flags), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(InvalidTraceParent);
        };
        let trace_id = TraceId::parse(trace).map_err(|_| InvalidTraceParent)?;
        if trace_id.is_all_zero() {
            return Err(InvalidTraceParent);
        }
        let parent_id = SpanId::parse(parent).ok_or(InvalidTraceParent)?;
        if flags.len() != 2 || !flags.bytes().all(is_lower_hex) {
            return Err(InvalidTraceParent);
        }
        let flags = u8::from_str_radix(flags, 16).map_err(|_| InvalidTraceParent)?;
        Ok(Self {
            trace_id,
            parent_id,
            // The other seven bits have no meaning in version 00 and are
            // not carried on.
            sampled: flags & 1 == 1,
        })
    }

    /// The trace.
    #[must_use]
    pub const fn trace_id(&self) -> &TraceId {
        &self.trace_id
    }

    /// The sender's span.
    #[must_use]
    pub const fn parent_id(&self) -> SpanId {
        self.parent_id
    }

    /// Whether the sender says it recorded the trace.
    #[must_use]
    pub const fn sampled(&self) -> bool {
        self.sampled
    }

    /// The header value: version `00`, the IDs and the flags.
    #[must_use]
    pub fn header_value(&self) -> String {
        format!(
            "00-{}-{}-{}",
            self.trace_id.as_str(),
            self.parent_id,
            if self.sampled { "01" } else { "00" }
        )
    }
}

/// A `tracestate` that was checked. It is opaque: nothing here reads a
/// member, it is never written into a span, and its `Debug` form says how
/// long it is and not what it holds, so that a debug log of a context does
/// not carry the caller's vendor state either.
#[derive(Clone, PartialEq, Eq)]
pub struct TraceState(String);

impl std::fmt::Debug for TraceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TraceState({} bytes)", self.0.len())
    }
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/')
}

/// A `tracestate` key: `simple-key` or `tenant@system` (W3C Trace Context,
/// section 3.3.1.3.1).
fn valid_key(key: &str) -> bool {
    let starts = |text: &str, digit_too: bool| {
        text.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || (digit_too && b.is_ascii_digit()))
    };
    match key.split_once('@') {
        None => starts(key, false) && key.len() <= 256 && key.bytes().all(is_key_char),
        Some((tenant, system)) => {
            starts(tenant, true)
                && tenant.len() <= 241
                && tenant.bytes().all(is_key_char)
                && starts(system, false)
                && system.len() <= 14
                && system.bytes().all(is_key_char)
        }
    }
}

/// A `tracestate` value: 1 to 256 printable ASCII characters other than `,`
/// and `=`, not ending in a space.
fn valid_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.ends_with(' ')
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=')
}

impl TraceState {
    /// Reads the `tracestate` of a request: the values of its header lines,
    /// in order. Several lines are one list.
    ///
    /// Empty and white-space-only members are accepted and not kept, as the
    /// W3C text requires ("Empty and whitespace-only list members are
    /// allowed. Vendors MUST accept empty tracestate headers", section
    /// 3.3.1.1): an empty header line, or a comma too many, is one. They
    /// count towards [`MAX_TRACESTATE_MEMBERS`], as in the list's grammar.
    ///
    /// Returns `None` when no member is kept, and for a list that is not
    /// accepted: one over [`MAX_TRACESTATE_BYTES`] or
    /// [`MAX_TRACESTATE_MEMBERS`], with a malformed member, or with a key
    /// that appears twice.
    #[must_use]
    pub fn parse(lines: &[&[u8]]) -> Option<Self> {
        // Every pair of adjacent field lines contributes a comma, even
        // when a line is empty. Check the combined size before copying.
        let mut joined = String::new();
        for (index, line) in lines.iter().enumerate() {
            let extra = line.len().checked_add(usize::from(index != 0))?;
            if joined.len().checked_add(extra)? > MAX_TRACESTATE_BYTES {
                return None;
            }
            if index != 0 {
                joined.push(',');
            }
            joined.push_str(std::str::from_utf8(line).ok()?);
        }
        let mut kept: Vec<&str> = Vec::new();
        let mut keys: Vec<&str> = Vec::new();
        for (index, member) in joined.split(',').enumerate() {
            if index >= MAX_TRACESTATE_MEMBERS {
                return None;
            }
            // White space is allowed around a comma and nowhere else.
            let member = member.trim_matches([' ', '\t']);
            if member.is_empty() {
                continue;
            }
            let (key, value) = member.split_once('=')?;
            if !valid_key(key) || !valid_value(value) || keys.contains(&key) {
                return None;
            }
            keys.push(key);
            kept.push(member);
        }
        if kept.is_empty() {
            return None;
        }
        Some(Self(kept.join(",")))
    }

    /// The header value: the members, separated by commas.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a request's trace came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The caller sent a trace context that was accepted, and the request
    /// continues that trace.
    Continued,
    /// The caller sent no `traceparent`, and the request starts a trace.
    StartedWithout,
    /// The caller sent a `traceparent` that was not accepted, or more than
    /// one, and the request starts a trace. Nothing the caller sent is kept.
    StartedInvalid,
}

/// The trace of one request as the gateway holds it: the trace, the
/// gateway's own span, and the caller's span if the trace was continued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanContext {
    trace_id: TraceId,
    span_id: SpanId,
    parent: Option<SpanId>,
    state: Option<TraceState>,
}

impl SpanContext {
    pub(crate) fn without_state(mut self) -> Self {
        self.state = None;
        self
    }

    /// Gate 1: decides the trace of an inbound request from the values of
    /// its `traceparent` and `tracestate` header lines.
    ///
    /// Exactly one accepted `traceparent` continues the caller's trace. None
    /// starts a new one. One that is not accepted, or more than one, also
    /// starts a new one, and the caller's `tracestate` is then discarded
    /// with it. A `tracestate` that is not accepted is discarded on its own.
    ///
    /// The caller's sampled flag is read and not obeyed: every request is
    /// traced, and a caller cannot switch the trace of its own request off.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails. No trace exists
    /// then.
    pub fn accept(
        traceparent: &[&[u8]],
        tracestate: &[&[u8]],
    ) -> Result<(Self, Origin), RandomError> {
        let span_id = SpanId::generate()?;
        if let [one] = traceparent
            && let Ok(parent) = TraceParent::parse(one)
        {
            return Ok((
                Self {
                    trace_id: parent.trace_id,
                    span_id,
                    parent: Some(parent.parent_id),
                    state: TraceState::parse(tracestate),
                },
                Origin::Continued,
            ));
        }
        let origin = if traceparent.is_empty() {
            Origin::StartedWithout
        } else {
            Origin::StartedInvalid
        };
        Ok((
            Self {
                trace_id: new_trace_id()?,
                span_id,
                parent: None,
                state: None,
            },
            origin,
        ))
    }

    /// The context of a span inside this one: the same trace, a new span,
    /// and this span as its parent.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails.
    pub fn child(&self) -> Result<Self, RandomError> {
        Ok(Self {
            trace_id: self.trace_id.clone(),
            span_id: SpanId::generate()?,
            parent: Some(self.span_id),
            state: self.state.clone(),
        })
    }

    /// The trace. This is the ID a refusal names to the caller and a
    /// receipt records.
    #[must_use]
    pub const fn trace_id(&self) -> &TraceId {
        &self.trace_id
    }

    /// This span.
    #[must_use]
    pub const fn span_id(&self) -> SpanId {
        self.span_id
    }

    /// The span this one is inside, if any.
    #[must_use]
    pub const fn parent(&self) -> Option<SpanId> {
        self.parent
    }

    /// The trace headers of a request this span sends to `hop`.
    ///
    /// The `traceparent` names this span as the parent and says the trace is
    /// recorded. The caller's `tracestate` is carried to a destination
    /// inside the boundary and never to one outside it.
    #[must_use]
    pub fn outbound(&self, hop: Hop) -> OutboundTrace {
        OutboundTrace {
            traceparent: TraceParent {
                trace_id: self.trace_id.clone(),
                parent_id: self.span_id,
                sampled: true,
            }
            .header_value(),
            tracestate: match hop {
                Hop::Internal => self.state.as_ref().map(|state| state.as_str().to_owned()),
                Hop::External => None,
            },
        }
    }
}

/// Where an outbound request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// A workload inside the boundary.
    Internal,
    /// A destination outside it.
    External,
}

/// The trace headers of one outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundTrace {
    /// The `traceparent` value.
    pub traceparent: String,
    /// The `tracestate` value, when there is one to send.
    pub tracestate: Option<String>,
}
