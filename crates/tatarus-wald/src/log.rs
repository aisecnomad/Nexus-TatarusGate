//! A line-per-event logger on standard error.
//!
//! The process logs with `tracing`, as the crates under it do, and this is the one place that
//! decides where the events go. It is small on purpose: a logging crate is supply-chain surface
//! in a process that decides which statements become durable.
//!
//! # What is written
//!
//! `ts=<unix seconds> level=<LEVEL> target=<module> message="..." key=value ...`
//!
//! Every value but a number or a boolean is rendered to text first and then written as a quoted
//! string whose quotes, backslashes and control characters are escaped. That holds for a plain
//! string, for a `%` value, for a `?` value and for an error, whatever its own `Display` or
//! `Debug` writes. A value that came from a peer therefore cannot end the line and start
//! another: a log line is a record of the process, not of what a caller asked it to write.
//! Events below `INFO` are dropped. Spans are not recorded.
//!
//! Nothing here reads a token, a key or a request body. The call sites decide what they log;
//! they pass the reason, the trace id and the identity, and not the content.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Writes events at `INFO` and above, one line each, to `W`.
#[derive(Debug)]
pub struct Log<W> {
    out: Mutex<W>,
    next_span: AtomicU64,
}

/// The logger the process installs.
pub type StderrLog = Log<std::io::Stderr>;

impl StderrLog {
    /// Installs the logger for the process.
    ///
    /// # Errors
    /// A logger was already installed.
    pub fn install() -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
        tracing::subscriber::set_global_default(Self::new(std::io::stderr()))
    }
}

impl<W> Log<W> {
    /// A logger that writes to `out`.
    #[must_use]
    pub fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
            next_span: AtomicU64::new(0),
        }
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // A `%` value reaches here as a wrapper whose `Debug` is its `Display` text as it is, an
        // error reaches here the same way, and a type's own `Debug` may write what it holds
        // unescaped. Render the value first and write the rendering as an escaped, quoted
        // string, so that nothing it contains can end the line and start another.
        let text = format!("{value:?}");
        self.string(field, &text);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.string(field, value);
    }

    // Numbers and booleans cannot hold a control character, so they are written as they are.
    fn record_u64(&mut self, field: &Field, value: u64) {
        write!(self.0, " {}={value}", field.name()).ok();
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        write!(self.0, " {}={value}", field.name()).ok();
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        write!(self.0, " {}={value}", field.name()).ok();
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        write!(self.0, " {}={value:?}", field.name()).ok();
    }
}

impl Fields<'_> {
    /// Writes ` name="text"` with the text escaped. A field name is a literal in the source of
    /// the call site, so it is not a value a peer can reach.
    fn string(&mut self, field: &Field, text: &str) {
        // `write!` to a `String` cannot fail.
        write!(self.0, " {}={text:?}", field.name()).ok();
    }
}

impl<W: Write + Send + 'static> Subscriber for Log<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        // `Level` orders by verbosity: `TRACE` is the greatest.
        *metadata.level() <= Level::INFO
    }

    fn new_span(&self, _attributes: &Attributes<'_>) -> Id {
        // Spans are not recorded, but the trait needs a nonzero id.
        Id::from_u64(
            self.next_span
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1),
        )
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |elapsed| elapsed.as_secs_f64());
        let mut line = String::with_capacity(160);
        write!(
            line,
            "ts={seconds:.3} level={} target={:?}",
            metadata.level(),
            metadata.target()
        )
        .ok();
        event.record(&mut Fields(&mut line));
        line.push('\n');
        // One write under the lock, so concurrent events do not interleave inside a line. An
        // output that cannot be written is not a reason to stop serving.
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        out.write_all(line.as_bytes()).ok();
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured(f: impl FnOnce()) -> String {
        let out = Shared::default();
        tracing::subscriber::with_default(Log::new(out.clone()), f);
        let bytes = out.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_peer_controlled_value_cannot_end_the_line() {
        let written = captured(|| {
            tracing::info!(caller = "agent\nts=1 level=INFO forged=\"yes\"", "refused");
        });
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.ends_with('\n'));
        assert!(written.contains("\\n"), "{written}");
        assert!(written.contains("message=\"refused\""), "{written}");
    }

    #[test]
    fn a_peer_controlled_value_in_the_message_cannot_end_the_line() {
        let caller = "agent\nts=1 level=ERROR forged";
        let written = captured(|| tracing::info!("refused {caller}"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.contains("refused agent\\nts=1"), "{written}");
    }

    /// A type that writes the text it holds, as it is, for both `Display` and `Debug`: what an error
    /// type from a dependency can do with text it was handed.
    struct Raw(&'static str);

    impl std::fmt::Display for Raw {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::fmt::Debug for Raw {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    #[test]
    fn a_displayed_value_cannot_end_the_line() {
        let error = Raw("dial failed\nts=1 level=ERROR forged=\"yes\"");
        let written = captured(|| tracing::info!(%error, "failed"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.ends_with('\n'));
        assert!(written.contains("error=\"dial failed\\nts=1"), "{written}");
        assert!(!written.contains("\nts=1"), "{written}");
    }

    #[test]
    fn a_debug_value_that_writes_raw_text_cannot_end_the_line() {
        let error = Raw("first\r\nts=1 level=ERROR forged");
        let written = captured(|| tracing::info!(?error, "failed"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(!written.contains('\r'), "{written}");
        assert!(written.contains("error=\"first\\r\\nts=1"), "{written}");
    }

    #[test]
    fn an_error_value_cannot_end_the_line() {
        let error = std::io::Error::other("refused\nts=1 level=ERROR forged");
        let written =
            captured(|| tracing::info!(error = &error as &dyn std::error::Error, "failed"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.contains("refused\\nts=1"), "{written}");
    }

    #[test]
    fn numbers_and_booleans_are_written_as_they_are() {
        let written = captured(|| {
            tracing::info!(
                count = 5_u64,
                delta = -3_i64,
                ok = true,
                ratio = 0.5_f64,
                "counted"
            );
        });
        assert!(
            written.contains(" message=\"counted\" count=5 delta=-3 ok=true ratio=0.5"),
            "{written}"
        );
    }

    #[test]
    fn events_below_info_are_dropped() {
        let written = captured(|| {
            tracing::debug!("chatter");
            tracing::trace!("more chatter");
            tracing::warn!("kept");
        });
        assert_eq!(written.lines().count(), 1, "{written}");
        assert!(written.contains("level=WARN"), "{written}");
    }
}
