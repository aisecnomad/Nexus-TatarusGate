//! A line-per-event log on standard error, for the service binary.
//!
//! The server and the crates under it log with `tracing`: the reason for a
//! refusal, a filter configured in a way the server cannot use, a
//! dependency that failed. Without a subscriber every one of those events
//! is dropped, and an operator sees only the status a caller got. This is
//! the subscriber the binary installs. It is small on purpose: a logging
//! framework is supply-chain surface in the process that holds the node's
//! audit key, and the workspace has none.
//!
//! # What is written
//!
//! One line for each event at `INFO` or above:
//!
//! ```text
//! ts=<unix seconds>.<milliseconds> level=<LEVEL> target=<module> message="..." key=value ...
//! ```
//!
//! An integer or a boolean is written as it is. Every other value is
//! rendered to text first, whether it came as a string, through `%`, through
//! `?` or as an error, and then written in double quotes. Inside the quotes
//! a quote and a backslash are escaped, and so is every character outside
//! printable ASCII, as `\u{..}`. A value that came from a peer therefore
//! cannot end the line and start another, carry a terminal escape sequence,
//! or reorder what a reader sees. A field name and the target are literals
//! in the source of the call site, which no peer reaches. Spans are not
//! recorded.
//!
//! What a call site passes is its own choice, and nothing here can tell a
//! secret from any other text. When this log was added, every `INFO`,
//! `WARN` and `ERROR` call site in this crate and in the crates the binary
//! links was read: they log reasons, counts, trace ids, identities, file
//! paths, digests and I/O errors, never a header value, a token, a key or a
//! body. A call site that logs one is a defect at that call site.
//!
//! A write blocks while standard error is full. A log reader that stops
//! reading stalls the threads that log; Envoy's timeouts then refuse the
//! calls those threads hold, which is the closed side.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Writes the events at `INFO` and above, one line each, to `W`.
#[derive(Debug)]
pub struct Log<W> {
    out: Mutex<W>,
    next_span: AtomicU64,
}

impl<W> Log<W> {
    /// A log that writes to `out`.
    #[must_use]
    pub const fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
            next_span: AtomicU64::new(0),
        }
    }
}

/// Installs a log on standard error as the process's subscriber.
///
/// # Errors
/// A subscriber is already installed.
pub fn install() -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(Log::new(std::io::stderr()))
}

impl<W: Write + Send + 'static> Subscriber for Log<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        // `Level` orders by verbosity: `TRACE` is the greatest.
        *metadata.level() <= Level::INFO
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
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
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut line = String::with_capacity(160);
        line.push_str("ts=");
        push_time(&mut line, since_epoch);
        // `write!` to a `String` cannot fail.
        write!(
            line,
            " level={} target={}",
            metadata.level(),
            metadata.target()
        )
        .ok();
        if let Some(message) = fields.message {
            line.push_str(" message=");
            push_quoted(&mut line, &message);
        }
        line.push_str(&fields.rest);
        line.push('\n');
        // One write under the lock, so that concurrent events do not
        // interleave inside a line. A log that cannot be written is not a
        // reason to stop serving.
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        out.write_all(line.as_bytes())
            .and_then(|()| out.flush())
            .ok();
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// An event's fields: the message, and the rest as ` name=value` pairs in
/// the order the call site wrote them.
#[derive(Default)]
struct Fields {
    message: Option<String>,
    rest: String,
}

impl Fields {
    fn bare(&mut self, field: &Field, value: impl std::fmt::Display) {
        write!(self.rest, " {}={value}", field.name()).ok();
    }

    fn text(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
            return;
        }
        write!(self.rest, " {}=", field.name()).ok();
        push_quoted(&mut self.rest, value);
    }
}

impl Visit for Fields {
    // Integers and booleans cannot hold a character a reader would
    // misread, so they are written as they are.
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.bare(field, value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.bare(field, value);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.bare(field, value);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.bare(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bare(field, value);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        // `NaN` and `inf` are text; quoted like any text.
        self.text(field, &value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.text(field, value);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.text(field, &value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // The message, a `%` value and an error all reach here as wrappers
        // whose `Debug` writes their text as it is; a type's own `Debug`
        // may too. Rendered first, the text is then escaped as a whole.
        self.text(field, &format!("{value:?}"));
    }
}

/// Writes a time as Unix seconds to the millisecond. The milliseconds are
/// padded to three digits, so `5` ms reads `.005` and not `.5`.
fn push_time(out: &mut String, since_epoch: Duration) {
    write!(
        out,
        "{}.{:03}",
        since_epoch.as_secs(),
        since_epoch.subsec_millis()
    )
    .ok();
}

/// Writes `text` in double quotes, with a quote, a backslash and every
/// character outside printable ASCII escaped.
fn push_quoted(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => {
                write!(out, "\\u{{{:x}}}", u32::from(other)).ok();
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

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
    fn a_value_from_a_peer_stays_on_its_line_and_inside_its_quotes() {
        let forged =
            "agent\"\nts=1 level=ERROR target=x message=\"forged\"\r\u{1b}[31m\u{202e}\u{2028}\\";
        let written = captured(|| tracing::warn!(caller = forged, "refused"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.ends_with('\n'));
        assert!(written.is_ascii(), "{written}");
        assert!(
            written.contains(
                " caller=\"agent\\\"\\nts=1 level=ERROR target=x message=\\\"forged\\\"\\r\\u{1b}[31m\\u{202e}\\u{2028}\\\\\""
            ),
            "{written}"
        );
        assert!(written.contains(" message=\"refused\""), "{written}");
    }

    #[test]
    fn a_value_from_a_peer_in_the_message_stays_on_its_line() {
        let caller = "agent\nts=1 level=ERROR forged";
        let written = captured(|| tracing::info!("refused {caller}"));
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(
            written.contains(" message=\"refused agent\\nts=1 level=ERROR forged\""),
            "{written}"
        );
    }

    /// What an error type from a dependency may do: write text it was
    /// handed, as it is, through both `Display` and `Debug`.
    struct Verbatim(&'static str);

    impl std::fmt::Display for Verbatim {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::fmt::Debug for Verbatim {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Verbatim {}

    #[test]
    fn display_debug_and_error_values_are_escaped_whatever_they_write() {
        let value = Verbatim("a\nb");
        let error: &(dyn std::error::Error + 'static) = &Verbatim("c\nd");
        let written = captured(|| {
            tracing::error!(shown = %value, debugged = ?value, error, "x");
        });
        assert_eq!(written.matches('\n').count(), 1, "{written}");
        assert!(written.contains(" shown=\"a\\nb\""), "{written}");
        assert!(written.contains(" debugged=\"a\\nb\""), "{written}");
        assert!(written.contains(" error=\"c\\nd\""), "{written}");
    }

    #[test]
    fn integers_and_booleans_are_bare_and_text_is_quoted() {
        let written = captured(|| {
            tracing::info!(
                count = 3_u64,
                delta = -2_i64,
                ok = true,
                ratio = 0.5_f64,
                name = "x",
                "done"
            );
        });
        assert!(written.starts_with("ts="), "{written}");
        assert!(
            written.contains(" level=INFO target=tatarus_extproc_server::log::tests message=\"done\" count=3 delta=-2 ok=true ratio=\"0.5\" name=\"x\"\n"),
            "{written}"
        );
    }

    #[test]
    fn the_time_is_unix_seconds_to_the_millisecond() {
        let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let written = captured(|| tracing::info!("now"));
        let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ts = written
            .strip_prefix("ts=")
            .and_then(|rest| rest.split(' ').next())
            .unwrap();
        let (seconds, millis) = ts.split_once('.').unwrap();
        assert_eq!(millis.len(), 3, "{written}");
        let at = seconds
            .parse::<u128>()
            .unwrap()
            .saturating_mul(1000)
            .saturating_add(millis.parse::<u128>().unwrap());
        let (before, after) = (before.as_millis(), after.as_millis());
        assert!(
            (before..=after).contains(&at),
            "{before} <= {at} <= {after}"
        );
        let mut early = String::new();
        push_time(&mut early, Duration::from_millis(1_765_400_000_005));
        assert_eq!(early, "1765400000.005");
    }

    #[test]
    fn events_below_info_are_dropped() {
        let written = captured(|| {
            tracing::debug!("not written");
            tracing::trace!("not written");
        });
        assert_eq!(written, "");
        let written = captured(|| tracing::info!("written"));
        assert!(written.contains(" level=INFO "), "{written}");
    }
}
