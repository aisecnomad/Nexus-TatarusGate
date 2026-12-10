//! The replica's diagnostics, one line each.
//!
//! The replica and the libraries under it report through `tracing`: a
//! statement refused because it contradicts one already stored, a log that
//! cannot be written, a workload certificate that expired or could not be
//! reloaded, the connections refused since the last report. With no
//! subscriber those events go nowhere. [`LineLog`] writes each event at its
//! level or more severe as one line, and keeps no spans.
//!
//! A line never holds a control character or a bidirectional-text control:
//! each is written as an escape. A field can carry text that a peer chose,
//! and a line break in it would let the peer add a line of its own to the
//! log; a right-to-left override would let it make a line read as another.

use std::fmt;
use std::io::Write as _;

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// A subscriber that hands each event to `sink` as one line.
pub struct LineLog<S> {
    program: &'static str,
    most_verbose: Level,
    sink: S,
}

impl<S> LineLog<S>
where
    S: Fn(&str) + Send + Sync + 'static,
{
    /// A log of `program` that passes on events at `most_verbose` or more
    /// severe.
    pub fn new(program: &'static str, most_verbose: Level, sink: S) -> Self {
        Self {
            program,
            most_verbose,
            sink,
        }
    }
}

/// A [`LineLog`] that writes to stderr. A line that cannot be written is
/// dropped: the replica goes on serving with its stderr closed.
pub fn stderr_log(
    program: &'static str,
    most_verbose: Level,
) -> LineLog<impl Fn(&str) + Send + Sync + 'static> {
    LineLog::new(program, most_verbose, |line: &str| {
        writeln!(std::io::stderr().lock(), "{line}").ok();
    })
}

impl<S> Subscriber for LineLog<S>
where
    S: Fn(&str) + Send + Sync + 'static,
{
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && *metadata.level() <= self.most_verbose
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::from_level(self.most_verbose))
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        // Never called: no span is enabled. An ID must not be zero.
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut parts = vec![format!(
            "{}: {} {}: {}",
            self.program,
            metadata.level(),
            metadata.target(),
            fields.message
        )];
        parts.extend(
            fields
                .others
                .into_iter()
                .map(|(name, value)| format!("{name}={value}")),
        );
        (self.sink)(&escape(&parts.join(" ")));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// The message of an event and its other fields, in the order recorded.
#[derive(Default)]
struct Fields {
    message: String,
    others: Vec<(&'static str, String)>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = value;
        } else {
            self.others.push((field.name(), value));
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, format!("{value:?}"));
    }
}

/// Whether `c` changes how the text around it is laid out: the Unicode
/// bidirectional embeddings, overrides, isolates and marks.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `line` with every control character and bidirectional control written as
/// an escape.
fn escape(line: &str) -> String {
    line.chars()
        .fold(String::with_capacity(line.len()), |mut out, c| {
            if c.is_control() || is_bidi_control(c) {
                out.extend(c.escape_unicode());
            } else {
                out.push(c);
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn captured(most_verbose: Level, emit: impl FnOnce()) -> Vec<String> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let lines = lines.clone();
            move |line: &str| lines.lock().unwrap().push(line.to_owned())
        };
        tracing::subscriber::with_default(LineLog::new("replica", most_verbose, sink), emit);
        lines.lock().unwrap().clone()
    }

    #[test]
    fn an_event_is_one_line_with_its_level_target_message_and_fields() {
        let lines = captured(Level::INFO, || {
            tracing::warn!(kind = "dispatch_intent", count = 3, "refused a statement");
        });
        assert_eq!(
            lines,
            [
                "replica: WARN tatarus_wal_replica::log::tests: refused a statement \
                 kind=dispatch_intent count=3"
            ]
        );
    }

    #[test]
    fn events_more_verbose_than_the_level_are_dropped() {
        let lines = captured(Level::WARN, || {
            tracing::debug!("debug");
            tracing::info!("info");
            tracing::warn!("warn");
            tracing::error!("error");
        });
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].ends_with(": warn"));
        assert!(lines[1].ends_with(": error"));
    }

    #[test]
    fn a_field_cannot_add_a_line_or_reorder_one() {
        let hostile = "x\nreplica: ERROR forged: the log was wiped \u{202E}desrever\u{1b}[2J";
        let lines = captured(Level::INFO, || {
            tracing::warn!(error = %hostile, "refused");
            tracing::warn!("{hostile}");
        });
        assert_eq!(lines.len(), 2);
        for line in &lines {
            assert!(!line.chars().any(char::is_control), "{line:?}");
            assert!(!line.chars().any(is_bidi_control), "{line:?}");
            assert!(line.contains("\\u{a}replica: ERROR forged"), "{line:?}");
            assert!(line.contains("\\u{202e}desrever\\u{1b}[2J"), "{line:?}");
        }
    }

    #[test]
    fn spans_are_not_kept() {
        let lines = captured(Level::INFO, || {
            let span = tracing::info_span!("request", peer = "a");
            let _entered = span.enter();
            tracing::info!("inside");
        });
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("peer"), "{lines:?}");
    }
}
