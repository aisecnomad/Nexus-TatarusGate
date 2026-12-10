//! The circuit breaker on calls to the fast-path service (`DEP-137`).
//!
//! The specification says the breaker "opens when 50% of them fail over a
//! 10-second window" and leaves the rest open (`DEP-Q17`): which calls it
//! covers, what a failure is, and when it closes. This module reads that as
//! follows, and each choice errs toward refusing calls rather than toward
//! waiting for a service that is not answering:
//!
//! - One breaker covers one fast-path endpoint. The caller makes one per
//!   endpoint it calls.
//! - A failure is any call that did not end in a valid answer in time: a
//!   timeout, a transport error, a reply that failed [`crate::contract`]'s
//!   checks. A valid answer that says `block` is a success: the service is
//!   healthy.
//! - The breaker opens when at least [`BreakerConfig::min_calls`] calls fall
//!   in the window and the share of failures among them reaches the
//!   threshold. Without a minimum one failed call in an idle minute would
//!   open it.
//! - Open, it admits nothing for [`BreakerConfig::cool_down`]. Then it admits
//!   one probe at a time. A probe that succeeds closes the breaker and
//!   clears its counts. A probe that fails, or that is never reported within
//!   the cool-down, opens it again.
//!
//! The window is ten buckets. A call counts for at least nine tenths of the
//! window and at most the whole of it.
//!
//! # The clock
//!
//! Time is the time elapsed on one monotonic clock since an origin the caller
//! picks, and every call into the breaker must use that clock and that
//! origin. A reading that is a little behind the latest one (a clock that
//! steps back by a moment) is treated as the latest, so time never runs
//! backwards inside the breaker. A reading that is behind the latest by more
//! than the window and the cool-down together cannot be a small step back: it
//! is either a clock that was reset or one earlier reading that was wrong
//! (one `Duration::MAX` is enough). The breaker then starts over from the new
//! reading: it closes, forgets the calls it counted, ignores every permit it
//! had handed out, and counts a clock reset (see [`Breaker::clock_resets`]).
//! Without that, one reading far in the future would hold the breaker's
//! notion of "now" there until real time caught up: an open breaker would
//! never reach its cool-down, and a closed one would never age out an old
//! success.
//!
//! Starting over closes the breaker, so a failing service has to fail again
//! (at least [`BreakerConfig::min_calls`] times in the window) before it is
//! cut off. That costs time, not safety: what happens to a call that is not
//! inspected is decided by [`crate::miss`], not by the breaker.

use std::time::Duration;

/// The window the specification gives: 10 seconds (`DEP-137`).
pub const SPECIFIED_WINDOW: Duration = Duration::from_secs(10);

/// The share of failures that opens the breaker, in basis points: 50%.
pub const SPECIFIED_THRESHOLD_BPS: u16 = 5_000;

/// The fewest calls in the window for which the breaker may open (`DEP-Q17`).
pub const DEFAULT_MIN_CALLS: u32 = 10;

/// How long an open breaker admits nothing (`DEP-Q17`).
pub const DEFAULT_COOL_DOWN: Duration = Duration::from_secs(5);

/// The longest window a [`BreakerConfig`] accepts: one hour.
pub const MAX_WINDOW: Duration = Duration::from_secs(3_600);

/// The longest cool-down a [`BreakerConfig`] accepts: one hour.
pub const MAX_COOL_DOWN: Duration = Duration::from_secs(3_600);

/// The largest minimum number of calls a [`BreakerConfig`] accepts. A larger
/// number is a breaker that does not open at any traffic the window can hold.
pub const MAX_MIN_CALLS: u32 = 10_000;

const BUCKETS: u64 = 10;
const BUCKET_SLOTS: usize = 10;
const FULL_BPS: u128 = 10_000;

/// Why a [`BreakerConfig`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The window is shorter than ten milliseconds, so a bucket would have no
    /// length.
    #[error("the window must be at least ten milliseconds")]
    WindowTooShort,
    /// The window is longer than [`MAX_WINDOW`].
    #[error("the window must be at most one hour")]
    WindowTooLong,
    /// The threshold is zero, which opens on any call, or above 100%.
    #[error("the threshold must be from 1 to 10,000 basis points")]
    ThresholdOutOfRange,
    /// The minimum number of calls is zero.
    #[error("the minimum number of calls cannot be zero")]
    NoMinimum,
    /// The minimum number of calls is above [`MAX_MIN_CALLS`].
    #[error("the minimum number of calls must be at most 10,000")]
    MinimumTooHigh,
    /// The cool-down is under one millisecond, the unit the breaker counts
    /// in, so an open breaker would admit at once.
    #[error("the cool-down must be at least one millisecond")]
    NoCoolDown,
    /// The cool-down is longer than [`MAX_COOL_DOWN`].
    #[error("the cool-down must be at most one hour")]
    CoolDownTooLong,
}

/// The settings of a [`Breaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    window: Duration,
    threshold_bps: u16,
    min_calls: u32,
    cool_down: Duration,
}

impl BreakerConfig {
    /// A breaker that opens when `threshold_bps` basis points of the calls in
    /// `window` fail, once there are `min_calls` of them, and that stays open
    /// for `cool_down`.
    ///
    /// # Errors
    /// [`ConfigError`] for a window under ten milliseconds or over an hour, a
    /// threshold outside 1 to 10,000, a minimum of zero or over 10,000 calls,
    /// or a cool-down under a millisecond or over an hour. The specification
    /// fixes 50% over 10 seconds; a deployment may move off that, inside
    /// these bounds.
    pub fn new(
        window: Duration,
        threshold_bps: u16,
        min_calls: u32,
        cool_down: Duration,
    ) -> Result<Self, ConfigError> {
        if window.as_millis() < u128::from(BUCKETS) {
            return Err(ConfigError::WindowTooShort);
        }
        if window > MAX_WINDOW {
            return Err(ConfigError::WindowTooLong);
        }
        if threshold_bps == 0 || u128::from(threshold_bps) > FULL_BPS {
            return Err(ConfigError::ThresholdOutOfRange);
        }
        if min_calls == 0 {
            return Err(ConfigError::NoMinimum);
        }
        if min_calls > MAX_MIN_CALLS {
            return Err(ConfigError::MinimumTooHigh);
        }
        // The breaker counts in milliseconds, so a cool-down is measured in
        // them: half a millisecond would round to none at all.
        if cool_down.as_millis() == 0 {
            return Err(ConfigError::NoCoolDown);
        }
        if cool_down > MAX_COOL_DOWN {
            return Err(ConfigError::CoolDownTooLong);
        }
        Ok(Self {
            window,
            threshold_bps,
            min_calls,
            cool_down,
        })
    }

    /// The window.
    #[must_use]
    pub const fn window(&self) -> Duration {
        self.window
    }

    /// The share of failures that opens the breaker, in basis points.
    #[must_use]
    pub const fn threshold_bps(&self) -> u16 {
        self.threshold_bps
    }

    /// The fewest calls in the window for which the breaker may open.
    #[must_use]
    pub const fn min_calls(&self) -> u32 {
        self.min_calls
    }

    /// How long an open breaker admits nothing.
    #[must_use]
    pub const fn cool_down(&self) -> Duration {
        self.cool_down
    }
}

impl Default for BreakerConfig {
    /// 50% over 10 seconds, as specified, with the minimum and the cool-down
    /// this crate chose.
    fn default() -> Self {
        Self {
            window: SPECIFIED_WINDOW,
            threshold_bps: SPECIFIED_THRESHOLD_BPS,
            min_calls: DEFAULT_MIN_CALLS,
            cool_down: DEFAULT_COOL_DOWN,
        }
    }
}

/// How a call that was admitted ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOutcome {
    /// A valid answer came in time.
    Success,
    /// The call timed out, could not be sent, or got an answer that was not
    /// valid.
    Failure,
}

/// Where a [`Breaker`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Calls go to the service.
    Closed,
    /// No call goes to the service.
    Open,
    /// One probe at a time goes to the service.
    HalfOpen,
}

/// Why a call was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The breaker is open and its cool-down has not passed.
    Open,
    /// The breaker is half open and a probe is out.
    ProbeInFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PermitKind {
    Normal,
    Probe,
}

/// Leave to make one call. Report how it ended with [`Breaker::record`].
///
/// A permit that is never reported changes nothing, except that an
/// unreported probe is treated as failed once the cool-down has passed. A
/// permit from before the breaker last changed state is ignored when it is
/// reported.
#[derive(Debug)]
#[must_use = "report how the call ended with Breaker::record"]
pub struct Permit {
    kind: PermitKind,
    generation: u64,
}

/// What [`Breaker::admit`] decided.
#[derive(Debug)]
#[must_use]
pub enum Admission {
    /// The call may go.
    Granted(Permit),
    /// The call may not go.
    Refused(Refusal),
}

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    /// The number of the bucket this slot holds, or none for an unused slot.
    number: Option<u64>,
    calls: u32,
    failures: u32,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Closed,
    Open { since_ms: u64 },
    HalfOpen { probe_started_ms: u64 },
}

/// The counts of calls in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowCounts {
    /// Calls that ended in the window.
    pub calls: u64,
    /// Those that failed.
    pub failures: u64,
}

/// The circuit breaker on one fast-path endpoint.
#[derive(Debug)]
pub struct Breaker {
    config: BreakerConfig,
    state: State,
    generation: u64,
    buckets: [Bucket; BUCKET_SLOTS],
    last_ms: u64,
    clock_resets: u64,
}

impl Breaker {
    /// A closed breaker.
    #[must_use]
    pub fn new(config: BreakerConfig) -> Self {
        Self {
            config,
            state: State::Closed,
            generation: 0,
            buckets: [Bucket::default(); BUCKET_SLOTS],
            last_ms: 0,
            clock_resets: 0,
        }
    }

    /// How many times the breaker has found a reading far behind the latest
    /// one and started over from it (see the module documentation). A count
    /// that grows means the clock the caller passes in is not one monotonic
    /// clock.
    #[must_use]
    pub const fn clock_resets(&self) -> u64 {
        self.clock_resets
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &BreakerConfig {
        &self.config
    }

    /// Where the breaker stands, as of the last time it was told.
    #[must_use]
    pub const fn state(&self) -> BreakerState {
        match self.state {
            State::Closed => BreakerState::Closed,
            State::Open { .. } => BreakerState::Open,
            State::HalfOpen { .. } => BreakerState::HalfOpen,
        }
    }

    /// The calls and failures in the window ending at `now`.
    #[must_use]
    pub fn counts(&mut self, now: Duration) -> WindowCounts {
        let now_ms = self.observe(now);
        self.counts_at(now_ms)
    }

    /// Whether a call may go to the service at `now`.
    pub fn admit(&mut self, now: Duration) -> Admission {
        let now_ms = self.observe(now);
        let cool_ms = millis(self.config.cool_down);
        match self.state {
            State::Closed => Admission::Granted(self.permit(PermitKind::Normal)),
            State::Open { since_ms } => {
                if now_ms.saturating_sub(since_ms) >= cool_ms {
                    self.enter(State::HalfOpen {
                        probe_started_ms: now_ms,
                    });
                    Admission::Granted(self.permit(PermitKind::Probe))
                } else {
                    Admission::Refused(Refusal::Open)
                }
            }
            State::HalfOpen { probe_started_ms } => {
                if now_ms.saturating_sub(probe_started_ms) >= cool_ms {
                    // The probe was never reported. The service is not
                    // known to be back, so the breaker opens again.
                    self.open(now_ms);
                    Admission::Refused(Refusal::Open)
                } else {
                    Admission::Refused(Refusal::ProbeInFlight)
                }
            }
        }
    }

    /// Reports how the call `permit` was for ended, at `now`.
    pub fn record(&mut self, now: Duration, permit: Permit, outcome: CallOutcome) {
        let now_ms = self.observe(now);
        if permit.generation != self.generation {
            return;
        }
        match (permit.kind, self.state) {
            (PermitKind::Normal, State::Closed) => {
                self.count(now_ms, outcome);
                if self.tripped(now_ms) {
                    self.open(now_ms);
                }
            }
            (PermitKind::Probe, State::HalfOpen { .. }) => match outcome {
                CallOutcome::Success => self.close(),
                CallOutcome::Failure => self.open(now_ms),
            },
            (PermitKind::Normal, State::Open { .. } | State::HalfOpen { .. })
            | (PermitKind::Probe, State::Closed | State::Open { .. }) => {}
        }
    }

    fn permit(&self, kind: PermitKind) -> Permit {
        Permit {
            kind,
            generation: self.generation,
        }
    }

    /// The time in milliseconds: the reading, or the latest one already seen
    /// when the reading is a little behind it. A reading far behind the
    /// latest one starts the breaker over from it (see the module
    /// documentation).
    fn observe(&mut self, now: Duration) -> u64 {
        let reading = millis(now);
        if reading >= self.last_ms {
            self.last_ms = reading;
        } else if self.last_ms.saturating_sub(reading) > self.reset_after_ms() {
            self.last_ms = reading;
            self.clock_resets = self.clock_resets.saturating_add(1);
            self.close();
        }
        self.last_ms
    }

    /// How far behind the latest reading a new one may be before it is taken
    /// for a different clock rather than a step back: what the breaker
    /// remembers (the window) and what it waits for (the cool-down).
    fn reset_after_ms(&self) -> u64 {
        millis(self.config.window).saturating_add(millis(self.config.cool_down))
    }

    fn bucket_ms(&self) -> u64 {
        (millis(self.config.window) / BUCKETS).max(1)
    }

    fn bucket_number(&self, now_ms: u64) -> u64 {
        now_ms.checked_div(self.bucket_ms()).unwrap_or(0)
    }

    fn slot(number: u64) -> usize {
        usize::try_from(number % BUCKETS).unwrap_or(0)
    }

    fn count(&mut self, now_ms: u64, outcome: CallOutcome) {
        let number = self.bucket_number(now_ms);
        let Some(bucket) = self.buckets.get_mut(Self::slot(number)) else {
            return;
        };
        if bucket.number != Some(number) {
            *bucket = Bucket {
                number: Some(number),
                calls: 0,
                failures: 0,
            };
        }
        bucket.calls = bucket.calls.saturating_add(1);
        if outcome == CallOutcome::Failure {
            bucket.failures = bucket.failures.saturating_add(1);
        }
    }

    fn counts_at(&self, now_ms: u64) -> WindowCounts {
        let current = self.bucket_number(now_ms);
        let mut counts = WindowCounts {
            calls: 0,
            failures: 0,
        };
        for bucket in &self.buckets {
            let Some(number) = bucket.number else {
                continue;
            };
            // `observe` never lets time run backwards, so no bucket is newer
            // than `current`.
            if current.saturating_sub(number) < BUCKETS {
                counts.calls = counts.calls.saturating_add(u64::from(bucket.calls));
                counts.failures = counts.failures.saturating_add(u64::from(bucket.failures));
            }
        }
        counts
    }

    fn tripped(&self, now_ms: u64) -> bool {
        let counts = self.counts_at(now_ms);
        if counts.calls < u64::from(self.config.min_calls) {
            return false;
        }
        u128::from(counts.failures).saturating_mul(FULL_BPS)
            >= u128::from(counts.calls).saturating_mul(u128::from(self.config.threshold_bps))
    }

    /// Every change of state goes through here and starts a new generation, so
    /// a permit handed out before the change is ignored when it is reported
    /// (a probe that was given up on cannot decide the next probe, and a call
    /// from before the breaker last closed cannot count in the new window).
    fn enter(&mut self, state: State) {
        self.state = state;
        self.generation = self.generation.saturating_add(1);
    }

    fn open(&mut self, now_ms: u64) {
        self.enter(State::Open { since_ms: now_ms });
    }

    fn close(&mut self) {
        self.enter(State::Closed);
        self.buckets = [Bucket::default(); BUCKET_SLOTS];
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
