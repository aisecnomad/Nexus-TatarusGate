//! A minimal, injection-safe line-per-event stderr logger for `tatarus-connector`.
//!
//! Mirrors `tatarus-extproc-server`'s zero-dependency `tracing::Subscriber` so
//! `INFO`, `WARN`, and `ERROR` events from the connector and backend are emitted
//! cleanly without adding a logging framework to the binary that holds the
//! backend credential. Every string field is double-quoted with quotes,
//! backslashes, and non-printable ASCII escaped as `\u{..}`.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Writes `INFO` and above events, one sanitized line each, to `W`.
#[derive(Debug)]
pub struct Log<W> {
    out: Mutex<W>,
    next_span: AtomicU64,
}

impl<W> Log<W> {
    /// Create a log writing to `out`.
    #[must_use]
    pub const fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
            next_span: AtomicU64::new(0),
        }
    }
}

/// Install the sanitized stderr log as the global `tracing` subscriber.
///
/// # Errors
/// Returns an error if a global subscriber is already installed.
pub fn install() -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(Log::new(std::io::stderr()))
}

impl<W: Write + Send + 'static> Subscriber for Log<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }

    fn new_span(&self, _attributes: &Attributes<'_>) -> Id {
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
        let mut line = String::with_capacity(192);
        line.push_str("ts=");
        push_time(&mut line, since_epoch);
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
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        out.write_all(line.as_bytes()).ok();
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn push_time(out: &mut String, since_epoch: Duration) {
    write!(
        out,
        "{}.{:03}",
        since_epoch.as_secs(),
        since_epoch.subsec_millis()
    )
    .ok();
}

fn push_quoted(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                write!(out, "\\u{{{:x}}}", u32::from(c)).ok();
            }
        }
    }
    out.push('"');
}

#[derive(Default)]
struct Fields {
    message: Option<String>,
    rest: String,
}

impl Fields {
    fn push_text(&mut self, field: &Field, text: &str) {
        if field.name() == "message" {
            self.message = Some(text.to_owned());
        } else {
            self.rest.push(' ');
            self.rest.push_str(field.name());
            self.rest.push('=');
            push_quoted(&mut self.rest, text);
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let mut buf = String::new();
        write!(buf, "{value:?}").ok();
        self.push_text(field, &buf);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.push_text(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            write!(self.rest, " {}={value}", field.name()).ok();
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            write!(self.rest, " {}={value}", field.name()).ok();
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            write!(self.rest, " {}={value}", field.name()).ok();
        }
    }
}
