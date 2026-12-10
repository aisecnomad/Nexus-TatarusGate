//! `DEP-137`: the circuit breaker opens at 50% failures over 10 seconds.

use std::time::Duration;

use tatarus_inspection_service::breaker::{
    Admission, Breaker, BreakerConfig, BreakerState, CallOutcome, ConfigError, DEFAULT_COOL_DOWN,
    DEFAULT_MIN_CALLS, Permit, Refusal, SPECIFIED_THRESHOLD_BPS, SPECIFIED_WINDOW, WindowCounts,
};

use crate::common::{ms, secs};

fn breaker() -> Breaker {
    Breaker::new(BreakerConfig::default())
}

/// Admits a call at `now`; the breaker must let it go.
fn permit(breaker: &mut Breaker, now: Duration) -> Permit {
    let Admission::Granted(permit) = breaker.admit(now) else {
        panic!("the breaker refused a call at {now:?}");
    };
    permit
}

/// A call that is admitted and ends at the same instant.
fn call(breaker: &mut Breaker, now: Duration, outcome: CallOutcome) {
    let permit = permit(breaker, now);
    breaker.record(now, permit, outcome);
}

fn refusal(breaker: &mut Breaker, now: Duration) -> Refusal {
    let Admission::Refused(refusal) = breaker.admit(now) else {
        panic!("the breaker let a call through at {now:?}");
    };
    refusal
}

/// Opens a default breaker at `now` with ten failures.
fn open(breaker: &mut Breaker, now: Duration) {
    for _ in 0..10 {
        call(breaker, now, CallOutcome::Failure);
    }
    assert_eq!(breaker.state(), BreakerState::Open);
}

#[test]
fn the_defaults_are_the_specified_window_and_threshold() {
    let config = BreakerConfig::default();
    assert_eq!(config.window(), secs(10));
    assert_eq!(config.window(), SPECIFIED_WINDOW);
    assert_eq!(config.threshold_bps(), 5_000);
    assert_eq!(config.threshold_bps(), SPECIFIED_THRESHOLD_BPS);
    assert_eq!(config.min_calls(), 10);
    assert_eq!(config.min_calls(), DEFAULT_MIN_CALLS);
    assert_eq!(config.cool_down(), secs(5));
    assert_eq!(config.cool_down(), DEFAULT_COOL_DOWN);
    assert_eq!(breaker().config(), &config);
}

#[test]
fn a_configuration_that_could_not_work_is_refused() {
    let ok = |window, threshold, min, cool| BreakerConfig::new(window, threshold, min, cool);
    assert!(ok(ms(10), 1, 1, ms(1)).is_ok());
    assert!(ok(secs(10), 10_000, 10, secs(5)).is_ok());
    assert_eq!(
        ok(ms(9), 5_000, 10, secs(5)).unwrap_err(),
        ConfigError::WindowTooShort
    );
    assert_eq!(
        ok(Duration::ZERO, 5_000, 10, secs(5)).unwrap_err(),
        ConfigError::WindowTooShort
    );
    assert_eq!(
        ok(secs(10), 0, 10, secs(5)).unwrap_err(),
        ConfigError::ThresholdOutOfRange
    );
    assert_eq!(
        ok(secs(10), 10_001, 10, secs(5)).unwrap_err(),
        ConfigError::ThresholdOutOfRange
    );
    assert_eq!(
        ok(secs(10), 5_000, 0, secs(5)).unwrap_err(),
        ConfigError::NoMinimum
    );
    assert_eq!(
        ok(secs(10), 5_000, 10, Duration::ZERO).unwrap_err(),
        ConfigError::NoCoolDown
    );
}

#[test]
fn a_new_breaker_is_closed_and_empty() {
    let mut breaker = breaker();
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert_eq!(
        breaker.counts(Duration::ZERO),
        WindowCounts {
            calls: 0,
            failures: 0
        }
    );
}

#[test]
fn forty_percent_failures_over_ten_seconds_leave_the_breaker_closed() {
    // The first half of the verification of DEP-137. Calls arrive every
    // 100 ms, ten to a second, and the last four of every ten fail, so the
    // share of failures in any prefix of at least ten calls never passes 40%.
    let mut breaker = breaker();
    for n in 0..400u64 {
        let outcome = if n % 10 >= 6 {
            CallOutcome::Failure
        } else {
            CallOutcome::Success
        };
        call(&mut breaker, ms(n * 100), outcome);
        assert_eq!(breaker.state(), BreakerState::Closed, "after call {n}");
    }
    let counts = breaker.counts(ms(39_900));
    assert!(counts.failures * 100 <= counts.calls * 40, "{counts:?}");
    assert!(counts.calls >= 90, "{counts:?}");
}

#[test]
fn fifty_percent_failures_over_ten_seconds_open_the_breaker() {
    // The second half: every other call fails.
    let mut breaker = breaker();
    for n in 0..9u64 {
        let outcome = if n % 2 == 0 {
            CallOutcome::Failure
        } else {
            CallOutcome::Success
        };
        call(&mut breaker, ms(n * 100), outcome);
        assert_eq!(breaker.state(), BreakerState::Closed, "after call {n}");
    }
    // The tenth call makes five failures in ten: exactly 50%.
    call(&mut breaker, ms(900), CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Open);
    assert_eq!(refusal(&mut breaker, ms(901)), Refusal::Open);
}

#[test]
fn the_threshold_itself_opens_the_breaker_and_one_failure_less_does_not() {
    let mut below = breaker();
    for n in 0..10u64 {
        let outcome = if n < 4 {
            CallOutcome::Failure
        } else {
            CallOutcome::Success
        };
        call(&mut below, ms(n), outcome);
    }
    assert_eq!(below.state(), BreakerState::Closed);

    let mut at = breaker();
    for n in 0..10u64 {
        let outcome = if n < 5 {
            CallOutcome::Failure
        } else {
            CallOutcome::Success
        };
        call(&mut at, ms(n), outcome);
    }
    assert_eq!(at.state(), BreakerState::Open);
}

#[test]
fn another_threshold_is_applied_as_given() {
    let config = BreakerConfig::new(secs(10), 3_000, 10, secs(5)).unwrap();
    let run = |failures: u64| {
        let mut breaker = Breaker::new(config);
        for n in 0..10u64 {
            let outcome = if n < failures {
                CallOutcome::Failure
            } else {
                CallOutcome::Success
            };
            call(&mut breaker, ms(n), outcome);
        }
        breaker.state()
    };
    assert_eq!(run(2), BreakerState::Closed);
    assert_eq!(run(3), BreakerState::Open);
    assert_eq!(run(10), BreakerState::Open);

    // 100% needs every call to fail.
    let strict = BreakerConfig::new(secs(10), 10_000, 10, secs(5)).unwrap();
    let mut breaker = Breaker::new(strict);
    for n in 0..9u64 {
        call(&mut breaker, ms(n), CallOutcome::Failure);
    }
    call(&mut breaker, ms(9), CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn the_breaker_waits_for_the_minimum_number_of_calls() {
    let mut breaker = breaker();
    for n in 0..9u64 {
        call(&mut breaker, ms(n), CallOutcome::Failure);
        assert_eq!(breaker.state(), BreakerState::Closed, "after call {n}");
    }
    call(&mut breaker, ms(9), CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);

    let one = BreakerConfig::new(secs(10), 5_000, 1, secs(5)).unwrap();
    let mut breaker = Breaker::new(one);
    call(&mut breaker, ms(0), CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);
}

#[test]
fn successes_never_open_the_breaker() {
    let mut breaker = breaker();
    for n in 0..500u64 {
        call(&mut breaker, ms(n * 10), CallOutcome::Success);
    }
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn an_open_breaker_admits_nothing_until_the_cool_down_has_passed() {
    let mut breaker = breaker();
    open(&mut breaker, secs(100));
    assert_eq!(refusal(&mut breaker, secs(100)), Refusal::Open);
    assert_eq!(refusal(&mut breaker, ms(104_999)), Refusal::Open);
    assert_eq!(breaker.state(), BreakerState::Open);
    // At the cool-down a probe goes.
    let probe = permit(&mut breaker, secs(105));
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
    breaker.record(secs(105), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn only_one_probe_goes_at_a_time() {
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    let probe = permit(&mut breaker, secs(5));
    assert_eq!(refusal(&mut breaker, secs(5)), Refusal::ProbeInFlight);
    assert_eq!(refusal(&mut breaker, ms(9_999)), Refusal::ProbeInFlight);
    breaker.record(ms(9_999), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn a_probe_that_succeeds_closes_the_breaker_with_a_clean_window() {
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    let probe = permit(&mut breaker, secs(5));
    breaker.record(secs(5), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert_eq!(
        breaker.counts(secs(5)),
        WindowCounts {
            calls: 0,
            failures: 0
        }
    );
    // The failures from before do not count against the closed breaker.
    for n in 0..9u64 {
        call(&mut breaker, secs(5) + ms(n), CallOutcome::Failure);
    }
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn a_probe_that_fails_opens_the_breaker_for_another_cool_down() {
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    let probe = permit(&mut breaker, secs(5));
    breaker.record(secs(6), probe, CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);
    assert_eq!(refusal(&mut breaker, ms(10_999)), Refusal::Open);
    let probe = permit(&mut breaker, secs(11));
    breaker.record(secs(11), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn a_probe_that_is_never_reported_is_given_up_on_after_the_cool_down() {
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    let lost = permit(&mut breaker, secs(5));
    assert_eq!(refusal(&mut breaker, ms(9_999)), Refusal::ProbeInFlight);
    // A cool-down after it started the probe, the breaker opens again.
    assert_eq!(refusal(&mut breaker, secs(10)), Refusal::Open);
    assert_eq!(breaker.state(), BreakerState::Open);
    // The lost probe's report, if it ever comes, changes nothing.
    breaker.record(secs(11), lost, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Open);
    // After another cool-down a new probe goes.
    let probe = permit(&mut breaker, secs(15));
    breaker.record(secs(15), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn a_call_reported_after_the_breaker_opened_does_not_change_it() {
    let mut breaker = breaker();
    // This call was admitted while the breaker was closed and is still out.
    let straggler = permit(&mut breaker, ms(0));
    open(&mut breaker, ms(1));
    breaker.record(ms(2), straggler, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Open);
    assert_eq!(refusal(&mut breaker, ms(3)), Refusal::Open);
}

#[test]
fn a_call_from_before_the_breaker_closed_again_is_not_counted_in_the_new_window() {
    let mut breaker = breaker();
    let straggler = permit(&mut breaker, ms(0));
    open(&mut breaker, ms(1));
    let probe = permit(&mut breaker, secs(6));
    breaker.record(secs(6), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
    breaker.record(secs(6), straggler, CallOutcome::Failure);
    assert_eq!(
        breaker.counts(secs(6)),
        WindowCounts {
            calls: 0,
            failures: 0
        }
    );
}

#[test]
fn a_call_ages_out_of_the_window_after_ten_seconds() {
    let mut breaker = breaker();
    call(&mut breaker, ms(0), CallOutcome::Failure);
    call(&mut breaker, ms(999), CallOutcome::Failure);
    call(&mut breaker, ms(1_000), CallOutcome::Success);
    assert_eq!(
        breaker.counts(ms(9_999)),
        WindowCounts {
            calls: 3,
            failures: 2
        }
    );
    // The first two were in the first second's bucket: they leave together
    // when the tenth second after it begins.
    assert_eq!(
        breaker.counts(ms(10_000)),
        WindowCounts {
            calls: 1,
            failures: 0
        }
    );
    assert_eq!(
        breaker.counts(ms(10_999)),
        WindowCounts {
            calls: 1,
            failures: 0
        }
    );
    assert_eq!(
        breaker.counts(ms(11_000)),
        WindowCounts {
            calls: 0,
            failures: 0
        }
    );
}

#[test]
fn failures_older_than_the_window_do_not_open_the_breaker() {
    let mut breaker = breaker();
    for n in 0..9u64 {
        call(&mut breaker, ms(n), CallOutcome::Failure);
    }
    // Eleven seconds on, the nine have left the window, so this is one call.
    call(&mut breaker, secs(11), CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Closed);
    assert_eq!(
        breaker.counts(secs(11)),
        WindowCounts {
            calls: 1,
            failures: 1
        }
    );
}

#[test]
fn a_bucket_is_reused_after_a_full_window() {
    // The slot that held second 0 holds second 10, then second 20.
    let mut breaker = breaker();
    call(&mut breaker, ms(500), CallOutcome::Failure);
    call(&mut breaker, ms(10_500), CallOutcome::Success);
    assert_eq!(
        breaker.counts(ms(10_500)),
        WindowCounts {
            calls: 1,
            failures: 0
        }
    );
    call(&mut breaker, ms(20_500), CallOutcome::Failure);
    assert_eq!(
        breaker.counts(ms(20_500)),
        WindowCounts {
            calls: 1,
            failures: 1
        }
    );
}

#[test]
fn a_failure_reported_with_an_earlier_time_still_counts() {
    // A clock reading that runs backwards must not hide a failure by filing
    // it under a second that has already left the window.
    let mut breaker = breaker();
    for _ in 0..9 {
        call(&mut breaker, secs(20), CallOutcome::Failure);
    }
    let last = permit(&mut breaker, secs(20));
    breaker.record(secs(1), last, CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);
}

#[test]
fn a_clock_that_runs_backwards_does_not_end_a_cool_down_early() {
    let mut breaker = breaker();
    open(&mut breaker, secs(100));
    assert_eq!(refusal(&mut breaker, secs(50)), Refusal::Open);
    assert_eq!(refusal(&mut breaker, ms(104_999)), Refusal::Open);
    assert_eq!(refusal(&mut breaker, secs(10)), Refusal::Open);
    let probe = permit(&mut breaker, secs(105));
    breaker.record(secs(105), probe, CallOutcome::Success);
}

#[test]
fn a_window_of_another_length_is_cut_into_ten_buckets() {
    let config = BreakerConfig::new(ms(100), 5_000, 2, ms(50)).unwrap();
    let mut breaker = Breaker::new(config);
    call(&mut breaker, ms(0), CallOutcome::Failure);
    assert_eq!(breaker.counts(ms(99)).calls, 1);
    assert_eq!(breaker.counts(ms(100)).calls, 0);
    // Two failures within the window open it.
    call(&mut breaker, ms(200), CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Closed);
    call(&mut breaker, ms(250), CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);
    // The cool-down is the configured 50 ms.
    assert_eq!(refusal(&mut breaker, ms(299)), Refusal::Open);
    let probe = permit(&mut breaker, ms(300));
    breaker.record(ms(300), probe, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::Closed);
}

#[test]
fn a_window_that_is_not_a_multiple_of_ten_milliseconds_still_works() {
    let config = BreakerConfig::new(ms(1_005), 5_000, 2, ms(50)).unwrap();
    let mut breaker = Breaker::new(config);
    call(&mut breaker, ms(0), CallOutcome::Failure);
    call(&mut breaker, ms(1_000), CallOutcome::Success);
    // 1,005 ms is ten buckets of 100 ms: second 0 is bucket 0 and leaves at
    // bucket 10.
    assert_eq!(breaker.counts(ms(999)).calls, 1);
    assert_eq!(breaker.counts(ms(1_000)).calls, 1);
}

#[test]
fn the_counts_are_calls_and_failures_in_the_window() {
    let mut breaker = breaker();
    call(&mut breaker, ms(0), CallOutcome::Success);
    call(&mut breaker, ms(1), CallOutcome::Failure);
    call(&mut breaker, ms(2), CallOutcome::Success);
    assert_eq!(
        breaker.counts(ms(3)),
        WindowCounts {
            calls: 3,
            failures: 1
        }
    );
}

#[test]
fn a_time_too_large_to_count_in_milliseconds_is_the_far_future_not_the_start() {
    // `Duration::MAX` has more milliseconds than a `u64` holds. It must read as
    // the latest time there is. Read as zero it would keep the cool-down from
    // ever passing.
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    assert!(matches!(
        breaker.admit(Duration::MAX),
        Admission::Granted(_)
    ));
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
}

#[test]
fn a_probe_given_up_on_cannot_decide_the_next_probe() {
    let mut breaker = breaker();
    open(&mut breaker, secs(0));
    let lost = permit(&mut breaker, secs(5));
    // The first probe is never reported and is given up on after the cool-down.
    assert_eq!(refusal(&mut breaker, secs(10)), Refusal::Open);
    // After another cool-down the second probe goes.
    let next = permit(&mut breaker, secs(15));
    // The first probe's report comes in late. It says nothing about the second.
    breaker.record(secs(16), lost, CallOutcome::Success);
    assert_eq!(breaker.state(), BreakerState::HalfOpen);
    assert_eq!(refusal(&mut breaker, secs(16)), Refusal::ProbeInFlight);
    // The second probe decides.
    breaker.record(secs(17), next, CallOutcome::Failure);
    assert_eq!(breaker.state(), BreakerState::Open);
}
