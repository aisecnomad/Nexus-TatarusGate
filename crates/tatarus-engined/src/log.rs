//! A line-per-event logger on standard error.
//!
//! The process logs with `tracing`, as the crates under it do, and this is
//! the one place that decides where the events go. It is small on purpose: a
//! logging crate is supply-chain surface in a process that decides egress.
//!
//! # What is written
//!
//! `ts=<unix seconds> level=<LEVEL> target=<module> message="..." key=value ...`
//!
//! Every value but a number or a boolean is rendered to text first and then
//! written as a quoted string whose quotes, backslashes and control
//! characters are escaped. A value that came from a peer therefore cannot
//! end the line and start another. Events below the configured level are
//! dropped; the default is `INFO`, at which no destination host of an allowed
//! request is written (the handler logs those at `DEBUG`). Spans are not
//! recorded.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Writes events at `max_level` and above, one line each, to `W`.
#[derive(Debug)]
pub struct Log<W> {
    out: Mutex<W>,
    max_level: Level,
    next_span: AtomicU64,
}

/// The logger the process installs.
pub type StderrLog = Log<std::io::Stderr>;

impl StderrLog {
    /// Installs the logger for the process, keeping events at `max_level`
    /// and above.
    ///
    /// # Errors
    /// A logger was already installed.
    pub fn install(max_level: Level) -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
        tracing::subscriber::set_global_default(Self::new(std::io::stderr(), max_level))
    }
}

impl<W> Log<W> {
    /// A logger that writes events at `max_level` and above to `out`.
    #[must_use]
    pub fn new(out: W, max_level: Level) -> Self {
        Self {
            out: Mutex::new(out),
            max_level,
            next_span: AtomicU64::new(0),
        }
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // A `%` value reaches here as a wrapper whose `Debug` is its
        // `Display` text, an error reaches here the same way, and a type's
        // own `Debug` may write what it holds unescaped. Render first and
        // write the rendering as an escaped, quoted string.
        let text = format!("{value:?}");
        self.string(field, &text);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.string(field, value);
    }

    // Numbers and booleans cannot hold a control character.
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
    /// Writes ` name="text"` with the text escaped. A field name is a literal
    /// in the source of the call site.
    fn string(&mut self, field: &Field, text: &str) {
        write!(self.0, " {}={text:?}", field.name()).ok();
    }
}

impl<W: Write + Send + 'static> Subscriber for Log<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        // `Level` orders by verbosity: `TRACE` is the greatest.
        *metadata.level() <= self.max_level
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
        // One write under the lock, so concurrent events do not interleave
        // inside a line. An output that cannot be written is not a reason to
        // stop serving.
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

    fn captured(level: Level, f: impl FnOnce()) -> String {
        let out = Shared::default();
        tracing::subscriber::with_default(Log::new(out.clone(), level), f);
        let bytes = out.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_peer_controlled_value_cannot_end_the_line() {
        let written = captured(Level::INFO, || {
            tracing::info!(host = "agent\nts=1 level=INFO forged=\"yes\"", "refused");
        });
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.ends_with('\n'));
        assert!(written.contains("\\n"), "{written}");
        assert!(written.contains("message=\"refused\""), "{written}");
    }

    #[test]
    fn a_displayed_error_cannot_end_the_line() {
        let error = std::io::Error::other("refused\nts=1 level=ERROR forged");
        let written = captured(Level::INFO, || tracing::warn!(%error, "failed"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.contains("refused\\nts=1"), "{written}");
    }

    #[test]
    fn numbers_and_booleans_are_written_as_they_are() {
        let written = captured(Level::INFO, || {
            tracing::info!(port = 443_u64, delta = -3_i64, ok = true, "counted");
        });
        assert!(
            written.contains(" message=\"counted\" port=443 delta=-3 ok=true"),
            "{written}"
        );
    }

    #[test]
    fn events_below_the_configured_level_are_dropped() {
        let at_info = captured(Level::INFO, || {
            tracing::debug!(host = "api.example.com", "allowed");
            tracing::info!("kept");
        });
        assert_eq!(at_info.lines().count(), 1, "{at_info}");
        assert!(!at_info.contains("api.example.com"), "{at_info}");
        let at_debug = captured(Level::DEBUG, || {
            tracing::debug!(host = "api.example.com", "allowed");
            tracing::trace!("chatter");
        });
        assert_eq!(at_debug.lines().count(), 1, "{at_debug}");
        assert!(at_debug.contains("api.example.com"), "{at_debug}");
    }
}
