//! A line-per-event logger on standard error.
//!
//! The process logs with `tracing`, as the crates under it do, and this is the one place that
//! decides where the events go. It is small on purpose: a logging crate is supply-chain surface
//! in the one process that holds the issuer key.
//!
//! # What is written
//!
//! `ts=<unix seconds> level=<LEVEL> target=<module> message="..." key=value ...`
//!
//! Every value is written with its `Debug` form, which escapes quotes, backslashes and control
//! characters. A value that came from a peer therefore cannot end the line and start another:
//! a log line is a record of the process, not of what a caller asked it to write. Events below
//! `INFO` are dropped. Spans are not recorded.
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
        // `write!` to a `String` cannot fail.
        if field.name() == "message" {
            // The message is `format_args!` output, whose `Debug` is its text as it is: a value
            // interpolated into it would be written raw. Render it to a string first, so it
            // is escaped and quoted like every other value.
            let text = format!("{value:?}");
            write!(self.0, " message={text:?}").ok();
        } else {
            write!(self.0, " {}={value:?}", field.name()).ok();
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_debug(field, &value);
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
