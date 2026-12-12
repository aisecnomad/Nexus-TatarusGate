//! Refusals are counted by kind, and a kind is written to the log at a limited
//! rate.
//!
//! A refusal is something a workload inside the trust domain can cause as
//! fast as its connection allows, and its log line names the caller, whose
//! SPIFFE ID may be 2 KiB long. A line for each would let one workload fill the
//! log and cost the service a write for every request it has already refused.
//! The listener in `tatarus-net` limits its own refusal logging the same way.
//!
//! A kind is a route and a fixed code. Both come from a fixed vocabulary, so
//! the table of kinds cannot grow with what callers send. For each kind:
//!
//! - The first refusal, and the first one after each [`REFUSAL_LOG_INTERVAL`],
//!   is written in full, with the caller, and says how many refusals of its
//!   kind were counted since the last line.
//! - The others are only counted.
//! - [`Refusals::flush`] writes the counts that are waiting. The service calls
//!   it every interval and when it stops, so a burst that ends is reported
//!   within one interval, and no refusal goes unaccounted for.
//!
//! The caller is escaped by the logger, as every value is.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tatarus_core::SpiffeId;

/// How often a kind of refusal is written in full, at most.
pub(crate) const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// What the log says about one refusal.
pub(crate) struct Refused<'a> {
    /// Who was refused, as the handshake proved.
    pub(crate) caller: &'a SpiffeId,
    /// The tenant the caller was admitted under, when it got that far.
    pub(crate) tenant: Option<&'a str>,
    /// The route the request was for, from a fixed set.
    pub(crate) route: &'static str,
    /// The status of the answer.
    pub(crate) status: u16,
    /// The fixed code written into the answer.
    pub(crate) code: &'static str,
}

/// One kind of refusal: when it may next be written in full, and how many
/// refusals of it have been counted since a line was last written.
#[derive(Default)]
struct Counted {
    /// Milliseconds after the start.
    next_line: u64,
    since_last_line: u64,
}

/// The refusals of one service, counted by kind.
pub(crate) struct Refusals {
    start: Instant,
    kinds: Mutex<BTreeMap<(&'static str, &'static str), Counted>>,
}

impl Refusals {
    /// An empty table, starting now.
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            kinds: Mutex::new(BTreeMap::new()),
        }
    }

    /// Counts a refusal, and writes it if its kind is due a line.
    pub(crate) fn note(&self, refused: &Refused<'_>) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.note_at(elapsed, refused);
    }

    /// As [`Refusals::note`], at `now` milliseconds after the start. Returns
    /// whether it wrote a line.
    fn note_at(&self, now: u64, refused: &Refused<'_>) -> bool {
        let counted = {
            let mut kinds = lock(&self.kinds);
            let kind = kinds.entry((refused.route, refused.code)).or_default();
            if now < kind.next_line {
                kind.since_last_line = kind.since_last_line.saturating_add(1);
                return false;
            }
            kind.next_line = now.saturating_add(
                u64::try_from(REFUSAL_LOG_INTERVAL.as_millis()).unwrap_or(u64::MAX),
            );
            std::mem::take(&mut kind.since_last_line)
        };
        // Written after the lock is released: the logger has a lock of its own.
        match refused.tenant {
            Some(tenant) => tracing::info!(
                caller = %refused.caller,
                tenant,
                route = refused.route,
                status = refused.status,
                code = refused.code,
                suppressed = counted,
                "request refused"
            ),
            None => tracing::info!(
                caller = %refused.caller,
                route = refused.route,
                status = refused.status,
                code = refused.code,
                suppressed = counted,
                "request refused"
            ),
        }
        true
    }

    /// Writes the counts that no line has carried yet, one line per kind.
    pub(crate) fn flush(&self) {
        let waiting: Vec<((&'static str, &'static str), u64)> = lock(&self.kinds)
            .iter_mut()
            .filter_map(|(kind, counted)| {
                let count = std::mem::take(&mut counted.since_last_line);
                (count > 0).then_some((*kind, count))
            })
            .collect();
        for ((route, code), suppressed) in waiting {
            tracing::info!(
                route,
                code,
                suppressed,
                "refusals were counted and not written one by one"
            );
        }
    }
}

/// Takes the table's lock, recovering a poisoned one: it holds counts only,
/// and a panic elsewhere must not stop the service from counting.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;

    use super::*;
    use crate::log::Log;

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

    /// What the logger wrote while `f` ran, one string per line.
    fn lines(f: impl FnOnce()) -> Vec<String> {
        let out = Shared::default();
        tracing::subscriber::with_default(Log::new(out.clone()), f);
        let bytes = out.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn caller(name: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://prod.tatarus.internal/ns/acme/sa/{name}")).unwrap()
    }

    fn refused<'a>(caller: &'a SpiffeId, route: &'static str, code: &'static str) -> Refused<'a> {
        Refused {
            caller,
            tenant: None,
            route,
            status: 403,
            code,
        }
    }

    /// The number after `field=` on a line.
    fn number(line: &str, field: &str) -> u64 {
        let rest = line.split(&format!(" {field}=")).nth(1).unwrap();
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().unwrap()
    }

    #[test]
    fn a_flood_of_one_kind_is_one_line_and_a_count() {
        let refusals = Refusals::new();
        let flooder = caller("flooder");
        let due = u64::try_from(REFUSAL_LOG_INTERVAL.as_millis()).unwrap();
        let written = lines(|| {
            assert!(refusals.note_at(0, &refused(&flooder, "other", "caller_not_allowed")));
            // Every millisecond of the interval brings another: none is written.
            for now in 1..due {
                assert!(!refusals.note_at(now, &refused(&flooder, "other", "caller_not_allowed")));
            }
        });
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(written[0].contains("caller=\"spiffe://"), "{written:?}");
        assert!(
            written[0].contains("code=\"caller_not_allowed\""),
            "{written:?}"
        );
        assert_eq!(number(&written[0], "suppressed"), 0);

        // The first refusal of the next interval is written, with the count of
        // the ones that were not.
        let next = lines(|| {
            assert!(refusals.note_at(due, &refused(&flooder, "other", "caller_not_allowed")));
        });
        assert_eq!(next.len(), 1, "{next:?}");
        assert_eq!(number(&next[0], "suppressed"), due.saturating_sub(1));
    }

    #[test]
    fn a_rare_kind_is_not_hidden_behind_a_flood_of_another() {
        let refusals = Refusals::new();
        let flooder = caller("flooder");
        let gateway = caller("gateway-egress");
        let written = lines(|| {
            assert!(refusals.note_at(0, &refused(&flooder, "other", "caller_not_allowed")));
            assert!(!refusals.note_at(1, &refused(&flooder, "other", "caller_not_allowed")));
            // A different code, and the same code on another route, are their
            // own kinds: each is written at once.
            assert!(refusals.note_at(2, &refused(&gateway, "/v1/audit", "pin_mismatch")));
            assert!(refusals.note_at(3, &refused(&gateway, "/v1/classify", "pin_mismatch")));
        });
        assert_eq!(written.len(), 3, "{written:?}");
    }

    #[test]
    fn the_counts_that_wait_are_written_once_and_lose_nothing() {
        let refusals = Refusals::new();
        let flooder = caller("flooder");
        let written = lines(|| {
            for now in [0, 5, 10, 15, 20] {
                refusals.note_at(now, &refused(&flooder, "other", "caller_not_allowed"));
            }
            refusals.flush();
            // Nothing is waiting any more, so a second flush writes nothing.
            refusals.flush();
        });
        assert_eq!(written.len(), 2, "{written:?}");
        assert!(
            written[0].contains("message=\"request refused\""),
            "{written:?}"
        );
        assert!(
            written[1].contains("message=\"refusals were counted"),
            "{written:?}"
        );
        assert_eq!(number(&written[1], "suppressed"), 4);
        // The line carries no caller: a summary names a kind, not a peer.
        assert!(!written[1].contains("caller="), "{written:?}");
    }

    #[test]
    fn every_refusal_is_accounted_for_by_a_line() {
        let refusals = Refusals::new();
        let flooder = caller("flooder");
        let interval = u64::try_from(REFUSAL_LOG_INTERVAL.as_millis()).unwrap();
        let mut total = 0_u64;
        let written = lines(|| {
            // Three bursts of 250, a few intervals apart.
            for burst in [0_u64, 3, 7] {
                for step in 0..250_u64 {
                    let now = burst.saturating_mul(interval).saturating_add(step);
                    refusals.note_at(now, &refused(&flooder, "/v1/audit", "shed"));
                    total = total.saturating_add(1);
                }
            }
            refusals.flush();
        });
        // One full line per burst and a summary for the last burst's tail.
        let counted: u64 = written
            .iter()
            .map(|line| number(line, "suppressed"))
            .fold(0_u64, u64::saturating_add);
        let full = written
            .iter()
            .filter(|line| line.contains("message=\"request refused\""))
            .count();
        assert_eq!(full, 3, "{written:?}");
        assert_eq!(counted.saturating_add(3), total, "{written:?}");
    }

    #[test]
    fn a_full_line_names_the_caller_the_tenant_the_route_the_status_and_the_code() {
        let refusals = Refusals::new();
        let peer = caller("agent");
        let written = lines(|| {
            refusals.note_at(
                0,
                &Refused {
                    caller: &peer,
                    tenant: Some("acme"),
                    route: "/v1/audit",
                    status: 503,
                    code: "shed",
                },
            );
        });
        assert_eq!(written.len(), 1, "{written:?}");
        assert!(written[0].contains("sa/agent"), "{written:?}");
        assert!(written[0].contains("tenant=\"acme\""), "{written:?}");
        assert!(written[0].contains("route=\"/v1/audit\""), "{written:?}");
        assert!(written[0].contains("status=503"), "{written:?}");
        assert!(written[0].contains("code=\"shed\""), "{written:?}");
    }
}
