//! What the service writes to its log when it refuses, and how much of it.
//!
//! The mint log (the Receipt WAL) records what was minted. What was turned away leaves nothing
//! there, so this log is the only place an operator can see who is being refused and why: a caller
//! that is probing, a gateway with the wrong identity, an agent that was revoked and is still
//! asking. Each refusal is one line at `INFO`, or at `WARN` when a dependency caused it, with:
//!
//! - `trace`, the identifier the caller was given, so that its report can be matched to the line;
//! - `reason` and `stage`, as the caller saw them;
//! - `route`, the endpoint the caller asked for;
//! - `peer`, the SPIFFE ID the connection proved;
//! - `detail`, for the refusal of a mint, the service's own account of which check failed, which
//!   is what the caller is not told.
//!
//! A body, a token and a header are never logged.
//!
//! # How much
//!
//! A line per refusal would let any holder of a certificate choose how fast the log grows. The
//! logger writes from the thread that is answering the request, so a standard error that nobody
//! is reading would then stall that thread. The lines are limited instead. Peers are spread over
//! a fixed number of buckets by a hash whose key is random for each process, so a peer cannot
//! predict which others it shares a bucket with. Each bucket writes at most
//! [`REFUSAL_LINES_PER_WINDOW`] lines in each window of [`REFUSAL_WINDOW_SECS`] seconds.
//!
//! The last line a bucket writes in a window that reached the limit says `limited=true`. The first
//! line it writes after that says how many refusals went unwritten (`unlogged`). A bucket that
//! goes quiet right after a flood does not report its count, but its last line said there was one.
//! The state is a fixed array: what a peer does cannot make it grow.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// How many refusal lines one bucket of peers may write in one window.
pub const REFUSAL_LINES_PER_WINDOW: u32 = 10;

/// How long a window is, in seconds.
pub const REFUSAL_WINDOW_SECS: u64 = 10;

/// How many buckets the peers are spread over. With this many, the process writes at most
/// `64 * 10` refusal lines in `10` seconds however many peers there are.
const BUCKETS: usize = 64;

/// What one bucket has written in its current window.
#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    window: u64,
    lines: u32,
    unlogged: u64,
}

/// Whether a refusal gets a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Write the line. `unlogged` refusals went unwritten since this bucket last wrote one, and
    /// `limited` says that this is the last line the bucket will write in this window.
    Write { unlogged: u64, limited: bool },
    /// Do not write it. It is counted, and the count is reported with the next line.
    Skip,
}

/// Decides which refusals are written.
pub(crate) struct RefusalLimiter {
    started: Instant,
    hasher: RandomState,
    buckets: Mutex<[Bucket; BUCKETS]>,
}

impl RefusalLimiter {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            hasher: RandomState::new(),
            buckets: Mutex::new([Bucket::default(); BUCKETS]),
        }
    }

    /// Whether a refusal of `peer` is written now.
    pub(crate) fn verdict(&self, peer: &str) -> Verdict {
        self.verdict_at(peer, self.started.elapsed().as_secs())
    }

    fn bucket_of(&self, peer: &str) -> usize {
        // A remainder of 64 fits a `usize`; the fallback is never taken.
        usize::try_from(self.hasher.hash_one(peer) % 64).unwrap_or(0)
    }

    fn verdict_at(&self, peer: &str, seconds: u64) -> Verdict {
        let window = seconds.checked_div(REFUSAL_WINDOW_SECS).unwrap_or(0);
        let index = self.bucket_of(peer);
        // The state is plain counters, so a panic elsewhere cannot have left it torn.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(bucket) = buckets.get_mut(index) else {
            // Not reachable: the index is below `BUCKETS`. An unexpected state writes the line.
            return Verdict::Write {
                unlogged: 0,
                limited: false,
            };
        };
        let carried = if bucket.window == window {
            0
        } else {
            let carried = bucket.unlogged;
            *bucket = Bucket {
                window,
                lines: 0,
                unlogged: 0,
            };
            carried
        };
        if bucket.lines >= REFUSAL_LINES_PER_WINDOW {
            bucket.unlogged = bucket.unlogged.saturating_add(1);
            return Verdict::Skip;
        }
        bucket.lines = bucket.lines.saturating_add(1);
        Verdict::Write {
            unlogged: carried,
            limited: bucket.lines >= REFUSAL_LINES_PER_WINDOW,
        }
    }
}

impl std::fmt::Debug for RefusalLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefusalLimiter").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u32 = REFUSAL_LINES_PER_WINDOW;

    /// Two peers that the limiter keeps in different buckets. The hash is keyed per limiter, so
    /// they are found, not named.
    fn peers_in_different_buckets(limiter: &RefusalLimiter) -> (String, String) {
        let first = "spiffe://example.org/ns/a/sa/first".to_owned();
        // A 64-way hash separates two names within a few tries.
        let other = (0_u32..)
            .map(|n| format!("spiffe://example.org/ns/a/sa/other-{n}"))
            .find(|other| limiter.bucket_of(other) != limiter.bucket_of(&first))
            .unwrap();
        (first, other)
    }

    #[test]
    fn a_bucket_writes_its_lines_and_then_counts() {
        let limiter = RefusalLimiter::new();
        let peer = "spiffe://example.org/ns/a/sa/noisy";
        for n in 1..=LIMIT {
            assert_eq!(
                limiter.verdict_at(peer, 0),
                Verdict::Write {
                    unlogged: 0,
                    limited: n == LIMIT
                },
                "line {n}"
            );
        }
        for _ in 0..25 {
            assert_eq!(limiter.verdict_at(peer, 9), Verdict::Skip);
        }
    }

    #[test]
    fn the_next_window_reports_what_was_not_written() {
        let limiter = RefusalLimiter::new();
        let peer = "spiffe://example.org/ns/a/sa/noisy";
        for _ in 0..(LIMIT + 25) {
            limiter.verdict_at(peer, 3);
        }
        assert_eq!(
            limiter.verdict_at(peer, REFUSAL_WINDOW_SECS),
            Verdict::Write {
                unlogged: 25,
                limited: false
            }
        );
        // The count is reported once.
        assert_eq!(
            limiter.verdict_at(peer, REFUSAL_WINDOW_SECS + 1),
            Verdict::Write {
                unlogged: 0,
                limited: false
            }
        );
    }

    #[test]
    fn a_count_survives_a_long_quiet_spell() {
        let limiter = RefusalLimiter::new();
        let peer = "spiffe://example.org/ns/a/sa/noisy";
        for _ in 0..(LIMIT + 3) {
            limiter.verdict_at(peer, 0);
        }
        assert_eq!(
            limiter.verdict_at(peer, 10 * REFUSAL_WINDOW_SECS + 4),
            Verdict::Write {
                unlogged: 3,
                limited: false
            }
        );
    }

    #[test]
    fn a_flood_by_one_peer_does_not_silence_a_peer_in_another_bucket() {
        let limiter = RefusalLimiter::new();
        let (noisy, quiet) = peers_in_different_buckets(&limiter);
        for _ in 0..(LIMIT * 20) {
            limiter.verdict_at(&noisy, 0);
        }
        assert_eq!(limiter.verdict_at(&noisy, 1), Verdict::Skip);
        assert_eq!(
            limiter.verdict_at(&quiet, 1),
            Verdict::Write {
                unlogged: 0,
                limited: false
            }
        );
    }

    #[test]
    fn however_many_peers_there_are_a_window_writes_a_bounded_number_of_lines() {
        let limiter = RefusalLimiter::new();
        let mut written = 0_u64;
        for n in 0..50_000_u32 {
            let peer = format!("spiffe://example.org/ns/a/sa/p{n}");
            if matches!(limiter.verdict_at(&peer, 0), Verdict::Write { .. }) {
                written += 1;
            }
        }
        assert!(
            written <= u64::from(LIMIT) * u64::try_from(BUCKETS).unwrap(),
            "{written} lines in one window"
        );
    }

    #[test]
    fn a_window_that_ends_with_no_overflow_reports_nothing() {
        let limiter = RefusalLimiter::new();
        let peer = "spiffe://example.org/ns/a/sa/occasional";
        assert!(matches!(
            limiter.verdict_at(peer, 0),
            Verdict::Write {
                unlogged: 0,
                limited: false
            }
        ));
        assert_eq!(
            limiter.verdict_at(peer, 3 * REFUSAL_WINDOW_SECS),
            Verdict::Write {
                unlogged: 0,
                limited: false
            }
        );
    }
}
