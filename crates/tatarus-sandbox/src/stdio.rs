//! Framing between Streamable HTTP and a stdio MCP server (`SBX-010`).
//!
//! A stdio server reads one JSON-RPC message per line on its standard input
//! and writes one per line on its standard output. The shim sits between
//! that and HTTP, and the line is where the two can be made to disagree:
//!
//! - **Towards the server.** The gateway decided on one message. If the
//!   bytes the shim writes hold a line break the server splits on, the
//!   server reads two messages and the second was never decided on.
//!   [`to_stdin_line`] therefore accepts exactly one strict JSON object,
//!   drops the raw line breaks that JSON allows between tokens, and writes
//!   the three other characters that common line readers split on (U+0085,
//!   U+2028, U+2029, which JSON allows raw inside a string) as `\u` escapes.
//!   The result has one line feed, at the end, and means the same message.
//! - **From the server.** The server is untrusted. [`StdoutFramer`] cuts its
//!   output into lines, holds each to a size limit and to strict JSON, and
//!   stops for good at the first line that breaks either. A server cannot
//!   make the shim buffer without bound or relay bytes that are not a
//!   message.
//!
//! The server's standard error is not a message channel. The adapter drains
//! and discards it, or logs a bounded prefix; nothing here reads it.

use tatarus_canon::{Limits, Value};
use tatarus_core::limits::size;

/// Size limits on one message in each direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdioLimits {
    /// The largest message written to the server, in bytes.
    pub max_request_bytes: usize,
    /// The largest message read from the server, in bytes, not counting the
    /// line feed that ends it.
    pub max_response_bytes: usize,
}

impl StdioLimits {
    /// The gateway's own request limit in both directions.
    pub const DEFAULT: Self = Self {
        max_request_bytes: size::MCP_REQUEST_MAX,
        max_response_bytes: size::MCP_REQUEST_MAX,
    };
}

impl Default for StdioLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why bytes were not accepted as one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// The message is larger than the limit for its direction.
    #[error("the message is larger than the limit")]
    TooLarge,
    /// The bytes are not one strict JSON document.
    #[error("the message is not strict JSON")]
    NotJson,
    /// The document is not a JSON object. A JSON-RPC message is one; batches
    /// are not relayed.
    #[error("the message is not a JSON object")]
    NotAnObject,
    /// The framer already failed. The server process must be ended, not
    /// read from again.
    #[error("the framer has stopped after an earlier failure")]
    Stopped,
}

fn check_object(bytes: &[u8], max_bytes: usize) -> Result<(), FrameError> {
    if bytes.len() > max_bytes {
        return Err(FrameError::TooLarge);
    }
    let limits = Limits {
        max_bytes,
        ..Limits::DEFAULT
    };
    match tatarus_canon::parse(bytes, &limits) {
        Ok(Value::Object(_)) => Ok(()),
        Ok(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => Err(FrameError::NotAnObject),
        Err(_) => Err(FrameError::NotJson),
    }
}

/// Turns the body of one HTTP request into the one line written to the
/// server's standard input, line feed included.
///
/// The output differs from the input only in bytes that carry no meaning:
/// raw carriage returns and line feeds are dropped, and U+0085, U+2028 and
/// U+2029 are written as escapes.
///
/// # Errors
/// [`FrameError::TooLarge`], [`FrameError::NotJson`] or
/// [`FrameError::NotAnObject`]. Nothing is written for a body that fails.
pub fn to_stdin_line(body: &[u8], limits: &StdioLimits) -> Result<Vec<u8>, FrameError> {
    check_object(body, limits.max_request_bytes)?;
    // The body is one valid JSON document in UTF-8. A raw CR or LF can only
    // be white space between tokens, and removing white space between tokens
    // never joins two of them. The three multi-byte characters below can
    // only stand inside a string, where the escape means the same character.
    let mut line = Vec::with_capacity(body.len().saturating_add(1));
    let mut rest = body;
    while let Some((&byte, tail)) = rest.split_first() {
        match byte {
            b'\n' | b'\r' => rest = tail,
            0xC2 if tail.first() == Some(&0x85) => {
                line.extend_from_slice(b"\\u0085");
                rest = tail.get(1..).unwrap_or_default();
            }
            0xE2 if tail.starts_with(&[0x80, 0xA8]) => {
                line.extend_from_slice(b"\\u2028");
                rest = tail.get(2..).unwrap_or_default();
            }
            0xE2 if tail.starts_with(&[0x80, 0xA9]) => {
                line.extend_from_slice(b"\\u2029");
                rest = tail.get(2..).unwrap_or_default();
            }
            _ => {
                line.push(byte);
                rest = tail;
            }
        }
    }
    // Escaping makes a line longer than its body. The limit is on what is
    // written, so it is checked again here.
    if line.len() > limits.max_request_bytes {
        return Err(FrameError::TooLarge);
    }
    line.push(b'\n');
    Ok(line)
}

/// Cuts a stdio server's standard output into messages.
#[derive(Debug)]
pub struct StdoutFramer {
    limits: StdioLimits,
    pending: Vec<u8>,
    stopped: bool,
}

impl StdoutFramer {
    /// A framer with nothing buffered.
    #[must_use]
    pub const fn new(limits: StdioLimits) -> Self {
        Self {
            limits,
            pending: Vec::new(),
            stopped: false,
        }
    }

    /// Whether the framer has stopped after a failure.
    #[must_use]
    pub const fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Takes the next bytes the server wrote and returns every message they
    /// complete, in order, without the line break. Blank lines are skipped.
    ///
    /// # Errors
    /// [`FrameError::TooLarge`] as soon as a line passes the limit, whether
    /// or not its end has arrived; [`FrameError::NotJson`] or
    /// [`FrameError::NotAnObject`] for a complete line that is not a message.
    /// After any error the framer returns [`FrameError::Stopped`]: messages
    /// completed earlier in the same chunk are not returned, and the server
    /// must be ended.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        if self.stopped {
            return Err(FrameError::Stopped);
        }
        let result = self.push_inner(chunk);
        if result.is_err() {
            self.stopped = true;
            self.pending = Vec::new();
        }
        result
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        let mut messages = Vec::new();
        let mut rest = chunk;
        while let Some(end) = rest.iter().position(|&byte| byte == b'\n') {
            let (head, tail) = rest.split_at(end);
            // The limit is checked before the bytes are copied, so a line is
            // never buffered past it.
            if self.pending.len().saturating_add(head.len()) > self.line_budget() {
                return Err(FrameError::TooLarge);
            }
            self.pending.extend_from_slice(head);
            rest = tail.get(1..).unwrap_or_default();
            let mut line = std::mem::take(&mut self.pending);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                continue;
            }
            check_object(&line, self.limits.max_response_bytes)?;
            // The line is valid JSON, so a carriage return left in it is
            // white space between tokens. It is dropped: a relay that frames
            // by lines, as server-sent events do, would cut the message there.
            line.retain(|&byte| byte != b'\r');
            messages.push(line);
        }
        if self.pending.len().saturating_add(rest.len()) > self.line_budget() {
            return Err(FrameError::TooLarge);
        }
        self.pending.extend_from_slice(rest);
        Ok(messages)
    }

    /// The most bytes a line may hold before its line feed: the message
    /// limit and one carriage return.
    const fn line_budget(&self) -> usize {
        self.limits.max_response_bytes.saturating_add(1)
    }

    /// Ends the stream when the server closes its standard output.
    ///
    /// # Errors
    /// [`FrameError::NotJson`] when bytes of an unfinished line remain: the
    /// server stopped in the middle of a message, and half a message is not
    /// relayed. [`FrameError::Stopped`] when the framer had already failed.
    pub fn finish(self) -> Result<(), FrameError> {
        if self.stopped {
            return Err(FrameError::Stopped);
        }
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(FrameError::NotJson)
        }
    }
}
