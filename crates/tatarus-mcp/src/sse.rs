//! A bounded, incremental reader for `text/event-stream` bodies.
//!
//! The grammar is the one in the WHATWG HTML Standard, section "Server-sent
//! events": lines end in CR, LF or CRLF (a CRLF split between two chunks is
//! still one terminator), a line that starts with `:` is a comment, a blank
//! line ends an event, `data` lines are joined with LF, and one leading space
//! after the colon is dropped. A byte order mark at the start of the stream
//! is ignored.
//!
//! It is stricter than a browser in three ways, because the gateway reads a
//! tool server's answer and not a web page: text that is not UTF-8 is an
//! error and not a replacement character, a stream that ends in the middle of
//! an event is an error and not a silently dropped event, and every size is
//! bounded in advance. Memory is at most the largest event plus the events
//! that one `feed` call completes, whatever the server sends.
//!
//! `id` and `retry` fields are read and ignored: the gateway does not resume
//! streams, so a server must not be able to steer it with either.

use crate::limits::{MAX_SSE_EVENT_TYPE_BYTES, MAX_SSE_EVENTS};

/// Why a stream was refused. No variant holds text from the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SseError {
    /// One event, with its field names and comments, is longer than allowed.
    #[error("an event in the stream is too large")]
    EventTooLarge,
    /// The stream is longer than allowed.
    #[error("the stream is too large")]
    StreamTooLarge,
    /// The stream has more events than allowed.
    #[error("the stream has too many events")]
    TooManyEvents,
    /// A line is not UTF-8.
    #[error("the stream is not valid UTF-8")]
    InvalidUtf8,
    /// An `event` field is longer than allowed.
    #[error("an event type in the stream is too long")]
    EventTypeTooLong,
    /// The stream ended before the blank line that ends an event.
    #[error("the stream ended inside an event")]
    Truncated,
}

/// One event of a stream.
#[derive(Clone, PartialEq, Eq)]
pub struct SseEvent {
    event: Option<String>,
    data: String,
}

impl SseEvent {
    /// The `event` field. `None` is the default type, `message`.
    #[must_use]
    pub fn event(&self) -> Option<&str> {
        self.event.as_deref()
    }

    /// The `data`, with the lines joined by LF and no trailing LF.
    #[must_use]
    pub fn data(&self) -> &str {
        &self.data
    }

    /// The data, by value.
    #[must_use]
    pub fn into_data(self) -> String {
        self.data
    }
}

impl std::fmt::Debug for SseEvent {
    // The data is a tool server's output and can be large and private.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseEvent")
            .field("event", &self.event)
            .field("data_bytes", &self.data.len())
            .finish()
    }
}

/// The incremental reader. Feed it chunks as they arrive, and call
/// [`SseParser::finish`] at the end of the stream.
pub struct SseParser {
    max_event_bytes: usize,
    max_stream_bytes: usize,
    stream_bytes: usize,
    event_bytes: usize,
    events: usize,
    line: Vec<u8>,
    pending_cr: bool,
    first_line: bool,
    data: String,
    has_data: bool,
    event: Option<String>,
}

impl std::fmt::Debug for SseParser {
    // It holds the part of an event that has arrived, which is a tool
    // server's output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SseParser")
            .field("stream_bytes", &self.stream_bytes)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

impl SseParser {
    /// A reader that refuses an event over `max_event_bytes` and a stream
    /// over `max_stream_bytes`.
    #[must_use]
    pub const fn new(max_event_bytes: usize, max_stream_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            max_stream_bytes,
            stream_bytes: 0,
            event_bytes: 0,
            events: 0,
            line: Vec::new(),
            pending_cr: false,
            first_line: true,
            data: String::new(),
            has_data: false,
            event: None,
        }
    }

    /// Reads one chunk and returns the events it completes.
    ///
    /// # Errors
    /// An [`SseError`] for the first rule the stream breaks. After an error
    /// the reader must not be used again.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        self.stream_bytes = self.stream_bytes.saturating_add(chunk.len());
        if self.stream_bytes > self.max_stream_bytes {
            return Err(SseError::StreamTooLarge);
        }
        let mut out = Vec::new();
        for &byte in chunk {
            self.push(byte, &mut out)?;
        }
        Ok(out)
    }

    /// Ends the stream.
    ///
    /// # Errors
    /// [`SseError::Truncated`] when the stream ends inside a line or inside
    /// an event that has data.
    pub fn finish(self) -> Result<(), SseError> {
        if self.line.is_empty() && !self.has_data {
            Ok(())
        } else {
            Err(SseError::Truncated)
        }
    }

    fn push(&mut self, byte: u8, out: &mut Vec<SseEvent>) -> Result<(), SseError> {
        if self.pending_cr {
            self.pending_cr = false;
            if byte == b'\n' {
                return Ok(());
            }
        }
        match byte {
            b'\r' => {
                self.pending_cr = true;
                self.end_line(out)
            }
            b'\n' => self.end_line(out),
            _ => {
                self.event_bytes = self.event_bytes.saturating_add(1);
                if self.event_bytes > self.max_event_bytes {
                    return Err(SseError::EventTooLarge);
                }
                self.line.push(byte);
                Ok(())
            }
        }
    }

    fn end_line(&mut self, out: &mut Vec<SseEvent>) -> Result<(), SseError> {
        let bytes = std::mem::take(&mut self.line);
        let line = String::from_utf8(bytes).map_err(|_| SseError::InvalidUtf8)?;
        let line = if std::mem::take(&mut self.first_line) {
            match line.strip_prefix('\u{feff}') {
                Some(rest) => rest.to_owned(),
                None => line,
            }
        } else {
            line
        };
        if line.is_empty() {
            return self.dispatch(out);
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line.as_str(), ""),
        };
        match field {
            "data" => {
                self.data.push_str(value);
                self.data.push('\n');
                self.has_data = true;
            }
            "event" => {
                if value.len() > MAX_SSE_EVENT_TYPE_BYTES {
                    return Err(SseError::EventTypeTooLong);
                }
                // WHATWG: an empty event type is the default `message`, which
                // this reader stores as `None` (`TG-AUD-104`).
                self.event = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            // `id` and `retry` steer reconnection, which the gateway does not
            // do. Any other field is not defined and is ignored, as the
            // standard says.
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut Vec<SseEvent>) -> Result<(), SseError> {
        self.event_bytes = 0;
        let event = self.event.take();
        let has_data = std::mem::take(&mut self.has_data);
        let mut data = std::mem::take(&mut self.data);
        if !has_data {
            return Ok(());
        }
        data.pop();
        self.events = self.events.saturating_add(1);
        if self.events > MAX_SSE_EVENTS {
            return Err(SseError::TooManyEvents);
        }
        out.push(SseEvent { event, data });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn read_all(stream: &[u8], chunk: usize) -> Result<Vec<SseEvent>, SseError> {
        let mut parser = SseParser::new(1024, 1 << 20);
        let mut events = Vec::new();
        for piece in stream.chunks(chunk.max(1)) {
            events.extend(parser.feed(piece)?);
        }
        parser.finish()?;
        Ok(events)
    }

    fn datas(events: &[SseEvent]) -> Vec<&str> {
        events.iter().map(SseEvent::data).collect()
    }

    #[test]
    fn reads_events_split_by_blank_lines() {
        let events = read_all(b"data: one\n\nevent: x\ndata: two\n\n", 1024).unwrap();
        assert_eq!(datas(&events), ["one", "two"]);
        assert_eq!(events.first().unwrap().event(), None);
        assert_eq!(events.get(1).unwrap().event(), Some("x"));
    }

    #[test]
    fn joins_data_lines_with_lf_and_drops_one_leading_space() {
        let events = read_all(b"data:  a\ndata\ndata: c\n\n", 1024).unwrap();
        assert_eq!(datas(&events), [" a\n\nc"]);
    }

    #[test]
    fn accepts_cr_lf_and_crlf_terminators() {
        for stream in [
            &b"data: a\r\rdata: b\r\r"[..],
            b"data: a\n\ndata: b\n\n",
            b"data: a\r\n\r\ndata: b\r\n\r\n",
        ] {
            assert_eq!(datas(&read_all(stream, 1024).unwrap()), ["a", "b"]);
        }
    }

    #[test]
    fn a_crlf_split_between_chunks_is_one_terminator() {
        let stream = b"data: a\r\n\r\ndata: b\r\n\r\n";
        for size in 1..stream.len() {
            assert_eq!(
                datas(&read_all(stream, size).unwrap()),
                ["a", "b"],
                "{size}"
            );
        }
    }

    #[test]
    fn ignores_comments_a_byte_order_mark_and_other_fields() {
        let events = read_all(
            "\u{feff}: hello\nid: 5\nretry: 10\nfoo: bar\ndata: x\n\n".as_bytes(),
            3,
        )
        .unwrap();
        assert_eq!(datas(&events), ["x"]);
    }

    #[test]
    fn an_empty_event_field_is_the_default_message() {
        let events = read_all(b"event:\ndata: hello\n\nevent: \ndata: there\n\n", 1024).unwrap();
        assert_eq!(datas(&events), ["hello", "there"]);
        assert_eq!(events[0].event(), None);
        assert_eq!(events[1].event(), None);
    }

    #[test]
    fn an_event_without_data_is_not_dispatched() {
        assert!(
            read_all(b"event: ping\n\n: c\n\n", 1024)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn refuses_text_that_is_not_utf8() {
        assert_eq!(
            read_all(b"data: \xff\n\n", 1024).unwrap_err(),
            SseError::InvalidUtf8
        );
    }

    #[test]
    fn refuses_a_stream_that_ends_inside_an_event() {
        assert_eq!(
            read_all(b"data: a\n", 1024).unwrap_err(),
            SseError::Truncated
        );
        assert_eq!(read_all(b"data: a", 1024).unwrap_err(), SseError::Truncated);
        assert_eq!(
            read_all(b"data: a\n\n: tail", 1024).unwrap_err(),
            SseError::Truncated
        );
        assert!(read_all(b"data: a\n\n", 1024).is_ok());
        assert!(read_all(b"", 1024).is_ok());
    }

    #[test]
    fn refuses_an_event_over_the_limit_before_it_ends() {
        let mut parser = SseParser::new(16, 1 << 20);
        assert_eq!(
            parser.feed(b"data: 0123456789012345678"),
            Err(SseError::EventTooLarge)
        );
    }

    #[test]
    fn counts_comments_towards_the_event_limit() {
        let mut parser = SseParser::new(16, 1 << 20);
        assert_eq!(
            parser.feed(b": aaaaaaaa\n: bbbbbbbb\n"),
            Err(SseError::EventTooLarge)
        );
    }

    #[test]
    fn refuses_a_stream_over_the_limit() {
        let mut parser = SseParser::new(1024, 8);
        assert!(parser.feed(b"data: a\n").is_ok());
        assert_eq!(parser.feed(b"\n"), Err(SseError::StreamTooLarge));
    }

    #[test]
    fn refuses_too_many_events() {
        let mut parser = SseParser::new(1024, usize::MAX);
        let chunk = "data: a\n\n".repeat(MAX_SSE_EVENTS);
        assert_eq!(parser.feed(chunk.as_bytes()).unwrap().len(), MAX_SSE_EVENTS);
        assert_eq!(parser.feed(b"data: a\n\n"), Err(SseError::TooManyEvents));
    }

    #[test]
    fn refuses_a_long_event_type() {
        let stream = format!(
            "event: {}\ndata: a\n\n",
            "x".repeat(MAX_SSE_EVENT_TYPE_BYTES + 1)
        );
        assert_eq!(
            read_all(stream.as_bytes(), 1024).unwrap_err(),
            SseError::EventTypeTooLong
        );
    }

    #[test]
    fn debug_does_not_print_data() {
        let events = read_all(b"data: secret\n\n", 1024).unwrap();
        assert!(!format!("{events:?}").contains("secret"));
    }

    proptest! {
        #[test]
        fn chunking_never_changes_what_is_read(
            parts in proptest::collection::vec(("[a-z]{0,3}", "[ -~]{0,20}", any::<bool>()), 0..8),
            terminator in prop_oneof![Just("\n"), Just("\r"), Just("\r\n")],
            size in 1usize..9,
        ) {
            let mut stream = String::new();
            for (event, data, comment) in &parts {
                if *comment {
                    stream.push_str(": note");
                    stream.push_str(terminator);
                }
                if !event.is_empty() {
                    stream.push_str("event: ");
                    stream.push_str(event);
                    stream.push_str(terminator);
                }
                for line in data.split('\n') {
                    stream.push_str("data: ");
                    stream.push_str(line);
                    stream.push_str(terminator);
                }
                stream.push_str(terminator);
            }
            let whole = read_all(stream.as_bytes(), stream.len().max(1));
            let pieces = read_all(stream.as_bytes(), size);
            prop_assert_eq!(whole, pieces);
        }
    }
}
