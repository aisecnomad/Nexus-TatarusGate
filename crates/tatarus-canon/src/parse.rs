use std::collections::HashSet;
use std::fmt;

use crate::number::{Number, NumberError};
use crate::value::{Object, Value};

/// Size and nesting limits, applied before and during parsing.
///
/// Gate 4 applies tiered limits per protocol (spec: *Request lifecycle*, size
/// limits). Depth is not fixed by the specification; 64 is this crate's
/// default and a route may lower it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted input, in bytes.
    pub max_bytes: usize,
    /// Deepest accepted nesting of arrays and objects.
    pub max_depth: usize,
}

const MIB: usize = 1024 * 1024;

impl Limits {
    /// MCP control messages and `tools/call` requests: 1 MiB.
    pub const MCP_REQUEST: Self = Self {
        max_bytes: MIB,
        max_depth: 64,
    };
    /// MCP responses, buffered and scanned whole: 4 MiB.
    pub const MCP_RESPONSE: Self = Self {
        max_bytes: 4 * MIB,
        max_depth: 64,
    };
    /// A2A JSON-RPC requests: 2 MiB.
    pub const A2A_REQUEST: Self = Self {
        max_bytes: 2 * MIB,
        max_depth: 64,
    };
    /// A2A JSON-RPC responses: 4 MiB.
    pub const A2A_RESPONSE: Self = Self {
        max_bytes: 4 * MIB,
        max_depth: 64,
    };
    /// LLM text requests: 16 MiB.
    pub const LLM_TEXT: Self = Self {
        max_bytes: 16 * MIB,
        max_depth: 64,
    };
    /// Small control documents: tokens, descriptors, signed configuration.
    pub const CONTROL: Self = Self {
        max_bytes: 256 * 1024,
        max_depth: 32,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::MCP_REQUEST
    }
}

/// What made the input unacceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// Input larger than [`Limits::max_bytes`] (maps to HTTP 413).
    TooLarge,
    /// Nesting deeper than [`Limits::max_depth`] (maps to HTTP 413).
    TooDeep,
    /// A UTF-8, UTF-16 or UTF-32 byte-order mark.
    ByteOrderMark,
    /// Bytes that are not UTF-8.
    InvalidUtf8,
    /// An object member name that already appeared in the same object.
    DuplicateKey,
    /// A `\u` escape naming an unpaired UTF-16 surrogate.
    LoneSurrogate,
    /// An escape sequence JSON does not define.
    InvalidEscape,
    /// A raw control character (U+0000–U+001F) inside a string.
    ControlCharacter,
    /// Text that does not follow the JSON number grammar.
    InvalidNumber,
    /// An integer literal outside ±(2^53 − 1), or a non-finite number.
    NumberOutOfRange,
    /// The input ended inside a value.
    UnexpectedEnd,
    /// A byte that cannot start or continue a value here.
    UnexpectedCharacter,
    /// Non-whitespace after the top-level value.
    TrailingData,
    /// An internal invariant failed; treated as a refusal.
    Internal,
}

/// A refusal with the byte offset where it was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    /// The reason.
    pub kind: ParseErrorKind,
    /// Byte offset into the input.
    pub offset: usize,
}

impl ParseError {
    pub(crate) fn internal() -> Self {
        Self {
            kind: ParseErrorKind::Internal,
            offset: 0,
        }
    }

    /// Whether the refusal is about size (HTTP 413) rather than form (HTTP 400).
    #[must_use]
    pub fn is_size_limit(&self) -> bool {
        matches!(
            self.kind,
            ParseErrorKind::TooLarge | ParseErrorKind::TooDeep
        )
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for ParseError {}

/// Parses untrusted bytes into a [`Value`].
///
/// The parser is iterative, so `max_depth` bounds heap use rather than the
/// call stack, and a hostile depth cannot overflow the thread stack.
///
/// # Errors
/// A [`ParseError`] naming the first problem found.
pub fn parse(input: &[u8], limits: &Limits) -> Result<Value, ParseError> {
    if input.len() > limits.max_bytes {
        return Err(ParseError {
            kind: ParseErrorKind::TooLarge,
            offset: limits.max_bytes,
        });
    }
    if starts_with_bom(input) {
        return Err(ParseError {
            kind: ParseErrorKind::ByteOrderMark,
            offset: 0,
        });
    }
    let text = std::str::from_utf8(input).map_err(|e| ParseError {
        kind: ParseErrorKind::InvalidUtf8,
        offset: e.valid_up_to(),
    })?;
    Parser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
        max_depth: limits.max_depth,
    }
    .run()
}

fn starts_with_bom(input: &[u8]) -> bool {
    const BOMS: [&[u8]; 5] = [
        b"\xef\xbb\xbf",
        b"\xff\xfe\x00\x00",
        b"\x00\x00\xfe\xff",
        b"\xff\xfe",
        b"\xfe\xff",
    ];
    BOMS.iter().any(|bom| input.starts_with(bom))
}

enum Frame {
    Array(Vec<Value>),
    Object {
        object: Object,
        seen: HashSet<String>,
        key: String,
    },
}

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError {
            kind,
            offset: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.bump();
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), ParseError> {
        match self.peek() {
            Some(b) if b == byte => {
                self.bump();
                Ok(())
            }
            Some(_) => Err(self.err(ParseErrorKind::UnexpectedCharacter)),
            None => Err(self.err(ParseErrorKind::UnexpectedEnd)),
        }
    }

    fn run(mut self) -> Result<Value, ParseError> {
        let mut stack: Vec<Frame> = Vec::new();
        'value: loop {
            self.skip_ws();
            let mut value = match self.peek() {
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(b'{') => {
                    self.open(&stack)?;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.bump();
                        Value::Object(Object::new())
                    } else {
                        let key = self.member_name(&HashSet::new())?;
                        stack.push(Frame::Object {
                            object: Object::new(),
                            seen: HashSet::new(),
                            key,
                        });
                        continue 'value;
                    }
                }
                Some(b'[') => {
                    self.open(&stack)?;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.bump();
                        Value::Array(Vec::new())
                    } else {
                        stack.push(Frame::Array(Vec::new()));
                        continue 'value;
                    }
                }
                Some(b'"') => Value::String(self.string()?),
                Some(b't') => self.literal("true", Value::Bool(true))?,
                Some(b'f') => self.literal("false", Value::Bool(false))?,
                Some(b'n') => self.literal("null", Value::Null)?,
                Some(b'-' | b'0'..=b'9') => Value::Number(self.number()?),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedCharacter)),
            };

            // Attach the completed value to its parent, closing parents as needed.
            loop {
                match stack.last_mut() {
                    None => {
                        self.skip_ws();
                        if self.pos != self.bytes.len() {
                            return Err(self.err(ParseErrorKind::TrailingData));
                        }
                        return Ok(value);
                    }
                    Some(Frame::Array(items)) => {
                        items.push(value);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.bump();
                                continue 'value;
                            }
                            Some(b']') => {
                                self.bump();
                                let Some(Frame::Array(items)) = stack.pop() else {
                                    return Err(ParseError::internal());
                                };
                                value = Value::Array(items);
                            }
                            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedCharacter)),
                            None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                        }
                    }
                    Some(Frame::Object { object, seen, key }) => {
                        let name = std::mem::take(key);
                        seen.insert(name.clone());
                        object.push_unchecked(name, value);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                self.bump();
                                self.skip_ws();
                                *key = self.member_name(seen)?;
                                continue 'value;
                            }
                            Some(b'}') => {
                                self.bump();
                                let Some(Frame::Object { object, .. }) = stack.pop() else {
                                    return Err(ParseError::internal());
                                };
                                value = Value::Object(object);
                            }
                            Some(_) => return Err(self.err(ParseErrorKind::UnexpectedCharacter)),
                            None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                        }
                    }
                }
            }
        }
    }

    /// Consumes `{` or `[` after checking the depth the new container reaches.
    fn open(&mut self, stack: &[Frame]) -> Result<(), ParseError> {
        if stack.len() >= self.max_depth {
            return Err(self.err(ParseErrorKind::TooDeep));
        }
        self.bump();
        Ok(())
    }

    /// Reads `"name"` and the following `:`, refusing a repeated name.
    fn member_name(&mut self, seen: &HashSet<String>) -> Result<String, ParseError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(if self.peek().is_none() {
                self.err(ParseErrorKind::UnexpectedEnd)
            } else {
                self.err(ParseErrorKind::UnexpectedCharacter)
            });
        }
        let name = self.string()?;
        if seen.contains(&name) {
            return Err(ParseError {
                kind: ParseErrorKind::DuplicateKey,
                offset: start,
            });
        }
        self.skip_ws();
        self.expect(b':')?;
        Ok(name)
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, ParseError> {
        let end = self.pos.saturating_add(word.len());
        match self.bytes.get(self.pos..end) {
            Some(slice) if slice == word.as_bytes() => {
                self.pos = end;
                Ok(value)
            }
            Some(_) => Err(self.err(ParseErrorKind::UnexpectedCharacter)),
            None => Err(self.err(ParseErrorKind::UnexpectedEnd)),
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.bump();
        }
        self.pos.saturating_sub(start)
    }

    fn number(&mut self) -> Result<Number, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => {
                self.bump();
                if let Some(b'0'..=b'9') = self.peek() {
                    return Err(self.err(ParseErrorKind::InvalidNumber)); // leading zero
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.err(ParseErrorKind::InvalidNumber)),
        }
        if self.peek() == Some(b'.') {
            self.bump();
            if self.digits() == 0 {
                return Err(self.err(ParseErrorKind::InvalidNumber));
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.bump();
            if let Some(b'+' | b'-') = self.peek() {
                self.bump();
            }
            if self.digits() == 0 {
                return Err(self.err(ParseErrorKind::InvalidNumber));
            }
        }
        let lexeme = self
            .text
            .get(start..self.pos)
            .ok_or_else(ParseError::internal)?;
        Number::from_valid_lexeme(lexeme).map_err(|e| ParseError {
            kind: match e {
                NumberError::NonFinite | NumberError::OutOfSafeRange => {
                    ParseErrorKind::NumberOutOfRange
                }
            },
            offset: start,
        })
    }

    fn hex4(&mut self) -> Result<u16, ParseError> {
        let end = self.pos.saturating_add(4);
        let digits = self
            .text
            .get(self.pos..end)
            .ok_or_else(|| self.err(ParseErrorKind::UnexpectedEnd))?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.err(ParseErrorKind::InvalidEscape));
        }
        let unit =
            u16::from_str_radix(digits, 16).map_err(|_| self.err(ParseErrorKind::InvalidEscape))?;
        self.pos = end;
        Ok(unit)
    }

    /// Reads a string starting at the opening quote.
    fn string(&mut self) -> Result<String, ParseError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            // Copy the longest run that needs no processing.
            let run_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.bump();
            }
            out.push_str(
                self.text
                    .get(run_start..self.pos)
                    .ok_or_else(ParseError::internal)?,
            );
            match self.peek() {
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(b'"') => {
                    self.bump();
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.bump();
                    let escape = self
                        .peek()
                        .ok_or_else(|| self.err(ParseErrorKind::UnexpectedEnd))?;
                    self.bump();
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(self.err(ParseErrorKind::InvalidEscape)),
                    }
                }
                Some(_) => return Err(self.err(ParseErrorKind::ControlCharacter)),
            }
        }
    }

    /// Decodes the `XXXX` after `\u`, joining a surrogate pair when present.
    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let first = self.hex4()?;
        let code_point = match first {
            0xD800..=0xDBFF => {
                if self.bytes.get(self.pos..self.pos.saturating_add(2)) != Some(b"\\u".as_slice()) {
                    return Err(self.err(ParseErrorKind::LoneSurrogate));
                }
                self.pos = self.pos.saturating_add(2);
                let second = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&second) {
                    return Err(self.err(ParseErrorKind::LoneSurrogate));
                }
                let high = u32::from(first).saturating_sub(0xD800);
                let low = u32::from(second).saturating_sub(0xDC00);
                (high << 10 | low).saturating_add(0x10000)
            }
            0xDC00..=0xDFFF => return Err(self.err(ParseErrorKind::LoneSurrogate)),
            _ => u32::from(first),
        };
        char::from_u32(code_point).ok_or_else(|| self.err(ParseErrorKind::LoneSurrogate))
    }
}
