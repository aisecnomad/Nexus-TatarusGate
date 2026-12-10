//! The Wilson interval of the miss measurement (`INS-139`, `INS-196`).

use tatarus_inspection_service::measure::{MAX_RATE_SAMPLE, MissMeasurement, Rate};

/// The Wilson score interval in floating point, for `z = 1.96`: the lower and
/// upper ends as shares.
fn reference(x: f64, n: f64) -> (f64, f64) {
    let z = 1.96_f64;
    let p = x / n;
    let denominator = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    (
        (centre - margin) / denominator,
        (centre + margin) / denominator,
    )
}

#[allow(clippy::cast_precision_loss)]
fn float(n: u64) -> f64 {
    n as f64
}

fn grid() -> Vec<(u64, u64)> {
    let mut cells = Vec::new();
    for n in [
        1u64,
        2,
        3,
        4,
        5,
        7,
        10,
        20,
        40,
        100,
        365,
        1_000,
        12_345,
        1_000_000,
        1_000_000_000,
        MAX_RATE_SAMPLE,
    ] {
        for x in [
            0,
            1,
            2,
            n / 10,
            n / 4,
            n / 3,
            n / 2,
            n.saturating_sub(2),
            n.saturating_sub(1),
            n,
        ] {
            if x <= n && !cells.contains(&(x, n)) {
                cells.push((x, n));
            }
        }
    }
    cells
}

/// The interval for `x` in `n` against the floating-point reference: rounded
/// outward, so never narrower than the true interval, and not much wider.
fn check_against_the_reference(x: u64, n: u64) {
    let rate = Rate::wilson(x, n).unwrap();
    let (low, high) = reference(float(x), float(n));
    let (low, high) = ((low * 1e4).max(0.0), (high * 1e4).min(1e4));
    let (lower, upper) = (f64::from(rate.lower_bps), f64::from(rate.upper_bps));
    // Rounding to a whole basis point costs less than one. Rounding the width
    // of the interval outward costs a little more: one unit of it is
    // 10^4 / (n * 10^4 + 38,416) of a basis point, and it is rounded up once
    // for the square and once for the root.
    let slack = 1.0 + 2.0e4 / (float(n) * 1e4 + 38_416.0) + 1e-6;
    assert!(lower <= low + 1e-6, "{x}/{n}: lower {lower} above {low}");
    assert!(
        lower >= low - slack,
        "{x}/{n}: lower {lower} far below {low}"
    );
    assert!(upper >= high - 1e-6, "{x}/{n}: upper {upper} below {high}");
    assert!(
        upper <= high + slack,
        "{x}/{n}: upper {upper} far above {high}"
    );
}

#[test]
fn the_interval_matches_a_floating_point_reference_within_a_basis_point() {
    for (x, n) in grid() {
        check_against_the_reference(x, n);
    }
}

#[test]
fn the_interval_is_never_narrower_than_the_true_one_for_any_small_sample() {
    // Every share of every sample up to sixty. The rounding of the root that
    // sets the width of the interval decides the last basis point in a few
    // hundred of these, and the sparse grid above does not reach them.
    for n in 1..=60u64 {
        for x in 0..=n {
            check_against_the_reference(x, n);
        }
    }
}

#[test]
fn the_point_estimate_is_rounded_to_the_nearest_basis_point() {
    for (x, n, expected) in [
        (0, 10, 0),
        (1, 3, 3_333),
        (2, 3, 6_667),
        (1, 8, 1_250),
        (1, 16, 625),
        (1, 20_000, 1),
        (1, 20_001, 0),
        (3, 40_000, 1),
        (1, 40_000, 0),
        (3, 4, 7_500),
        (10, 10, 10_000),
    ] {
        assert_eq!(Rate::wilson(x, n).unwrap().point_bps, expected, "{x}/{n}");
    }
}

#[test]
fn the_interval_contains_the_point_and_stays_within_zero_and_one() {
    for (x, n) in grid() {
        let rate = Rate::wilson(x, n).unwrap();
        assert!(rate.lower_bps <= rate.point_bps, "{x}/{n}: {rate:?}");
        assert!(rate.point_bps <= rate.upper_bps, "{x}/{n}: {rate:?}");
        assert!(rate.upper_bps <= 10_000, "{x}/{n}: {rate:?}");
        assert_eq!((rate.count, rate.of), (x, n));
    }
}

#[test]
fn none_of_a_sample_has_a_lower_end_of_zero_and_all_of_it_an_upper_end_of_one() {
    for n in [1u64, 5, 10, 1_000, 1_000_000_000] {
        let none = Rate::wilson(0, n).unwrap();
        assert_eq!((none.lower_bps, none.point_bps), (0, 0), "{n}");
        assert!(none.upper_bps > 0, "{n}");
        let all = Rate::wilson(n, n).unwrap();
        assert_eq!((all.upper_bps, all.point_bps), (10_000, 10_000), "{n}");
        assert!(all.lower_bps < 10_000, "{n}");
    }
}

#[test]
fn ten_calls_with_no_disagreement_cannot_rule_out_a_quarter() {
    // The reason an interval is published: 0 of 10 is not "0%".
    let rate = Rate::wilson(0, 10).unwrap();
    assert_eq!(rate.point_bps, 0);
    assert!((2_700..=2_800).contains(&rate.upper_bps), "{rate:?}");
}

#[test]
fn more_data_narrows_the_interval() {
    let width = |x, n| {
        let rate = Rate::wilson(x, n).unwrap();
        rate.upper_bps - rate.lower_bps
    };
    assert!(width(10, 100) > width(100, 1_000));
    assert!(width(100, 1_000) > width(1_000, 10_000));
    assert!(width(0, 10) > width(0, 1_000));
}

#[test]
fn the_interval_moves_up_with_the_count() {
    let mut last = Rate::wilson(0, 200).unwrap();
    for x in 1..=200 {
        let rate = Rate::wilson(x, 200).unwrap();
        assert!(rate.lower_bps >= last.lower_bps, "{x}");
        assert!(rate.upper_bps >= last.upper_bps, "{x}");
        assert!(rate.point_bps >= last.point_bps, "{x}");
        last = rate;
    }
}

#[test]
fn no_rate_is_made_from_nothing_or_from_more_than_the_sample() {
    assert_eq!(MAX_RATE_SAMPLE, 1_000_000_000_000);
    assert_eq!(Rate::wilson(0, 0), None);
    assert_eq!(Rate::wilson(1, 0), None);
    assert_eq!(Rate::wilson(5, 4), None);
    assert!(Rate::wilson(4, 4).is_some());
    assert!(Rate::wilson(0, MAX_RATE_SAMPLE).is_some());
    assert!(Rate::wilson(MAX_RATE_SAMPLE, MAX_RATE_SAMPLE).is_some());
    assert!(Rate::wilson(1, MAX_RATE_SAMPLE + 1).is_none());
    assert!(Rate::wilson(u64::MAX, u64::MAX).is_none());
}

#[test]
fn an_empty_measurement_reports_zeros_and_no_rate() {
    let report = MissMeasurement::new().report();
    assert_eq!(report, MissMeasurement::default().report());
    assert_eq!(
        (
            report.selected,
            report.dropped_full,
            report.dropped_tenant,
            report.expired,
            report.unanswered,
            report.decided,
            report.aligned
        ),
        (0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(report.not_aligned, None);
    assert_eq!(report.unsure, None);
}
