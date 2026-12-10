//! What the sample of low-risk traffic says about the fast path (`INS-139`,
//! `INS-196`).
//!
//! Every call in the sample was passed by the fast path and sent, after the
//! answer had gone, to the deep path. The deep path's verdict on it is the
//! *only* thing that is kept: it changes nothing about the call. What the
//! verdicts add up to is [`MissReport`].
//!
//! # What the report says, and what it does not
//!
//! A verdict of `not_aligned` or `unsure` on a call the fast path passed is a
//! **disagreement with the auditor**. It is not a proven miss: the auditor is
//! a model with its own error rate (`INS-194` to `INS-197`), and a lead for
//! review is the most a disagreement is. Counting how many calls are in
//! dispute, out of how many were audited, is still the cheapest way to learn
//! that the fast path has gone blind to something, and to learn it before an
//! incident does.
//!
//! Each rate comes with the number of audited calls it is a share of and a
//! Wilson score interval at 95% confidence, so a rate from forty calls is not
//! mistaken for one from forty thousand. The interval assumes the audited
//! calls are independent draws. Calls repeated verbatim are not independent;
//! [`crate::sample::SampleQueue`] audits a given call once.
//!
//! The report also counts the calls that were selected and not audited:
//! dropped because the queue was full, expired in the queue, or sent and never
//! answered. A sample that is shed when the deep path is busy is biased
//! toward quiet periods, and the report shows how much was shed so the reader
//! can judge it.
//!
//! Nothing in this module publishes anything.

use tatarus_inspection::AuditVerdict;

/// The largest number of audited calls a rate is computed for: past it the
/// arithmetic could overflow, and a measurement that large is not made here.
pub const MAX_RATE_SAMPLE: u64 = 1_000_000_000_000;

/// `z²` for a 95% interval, `1.96²`, in units of one ten-thousandth.
const Z_SQUARED_E4: u128 = 38_416;
/// `z² / 2`, in units of one ten-thousandth.
const HALF_Z_SQUARED_E4: u128 = 19_208;
/// `z² / 4` times ten thousand, in units of one ten-thousandth.
const QUARTER_Z_SQUARED_E4: u128 = 9_604;
const E4: u128 = 10_000;

/// A share of audited calls, with the interval it lies in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Audited calls the verdict applies to.
    pub count: u64,
    /// Audited calls in all: the sample size.
    pub of: u64,
    /// `count / of`, in basis points, rounded to the nearest.
    pub point_bps: u16,
    /// The lower end of the 95% Wilson interval, in basis points, rounded
    /// down.
    pub lower_bps: u16,
    /// The upper end of the 95% Wilson interval, in basis points, rounded up.
    pub upper_bps: u16,
}

impl Rate {
    /// The rate of `count` in `of`, or `None` when `of` is zero, when
    /// `count` is more than `of`, or when `of` is over [`MAX_RATE_SAMPLE`].
    ///
    /// The interval is the Wilson score interval for `z = 1.96`, computed in
    /// integers. The lower end is rounded down and the upper end up, so the
    /// stated interval is never narrower than the true one.
    #[must_use]
    pub fn wilson(count: u64, of: u64) -> Option<Self> {
        if of == 0 || count > of || of > MAX_RATE_SAMPLE {
            return None;
        }
        let x = u128::from(count);
        let n = u128::from(of);
        let misses = n.checked_sub(x)?;

        // Writing H for z·sqrt(x(n−x)/n + z²/4) in units of 1/10,000:
        // H² = z²·(10⁴·x(n−x) + (z²/4)·10⁴·n) / n, with z² = 38,416/10,000.
        let spread = x.checked_mul(misses)?.checked_mul(E4)?;
        let base = n.checked_mul(QUARTER_Z_SQUARED_E4)?;
        let numerator = spread.checked_add(base)?.checked_mul(Z_SQUARED_E4)?;
        let h_squared = ceil_div(numerator, n)?;
        let half = ceil_sqrt(h_squared)?;

        let centre = x.checked_mul(E4)?.checked_add(HALF_Z_SQUARED_E4)?;
        let denominator = n.checked_mul(E4)?.checked_add(Z_SQUARED_E4)?;

        let lower_numerator = centre.saturating_sub(half);
        let lower = lower_numerator.checked_mul(E4)?.checked_div(denominator)?;
        let upper_numerator = centre.checked_add(half)?;
        let upper = ceil_div(upper_numerator.checked_mul(E4)?, denominator)?.min(E4);

        let point_bps = x
            .checked_mul(E4)?
            .checked_mul(2)?
            .checked_add(n)?
            .checked_div(n.checked_mul(2)?)?;

        Some(Self {
            count,
            of,
            point_bps: u16::try_from(point_bps).ok()?,
            lower_bps: u16::try_from(lower).ok()?,
            upper_bps: u16::try_from(upper).ok()?,
        })
    }
}

fn ceil_div(numerator: u128, denominator: u128) -> Option<u128> {
    let quotient = numerator.checked_div(denominator)?;
    if numerator.checked_rem(denominator)? == 0 {
        Some(quotient)
    } else {
        quotient.checked_add(1)
    }
}

fn ceil_sqrt(value: u128) -> Option<u128> {
    let root = value.isqrt();
    if root.checked_mul(root)? == value {
        Some(root)
    } else {
        root.checked_add(1)
    }
}

/// The counts the sample produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MissMeasurement {
    selected: u64,
    dropped_full: u64,
    dropped_tenant: u64,
    expired: u64,
    unanswered: u64,
    aligned: u64,
    not_aligned: u64,
    unsure: u64,
}

impl MissMeasurement {
    /// An empty measurement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            selected: 0,
            dropped_full: 0,
            dropped_tenant: 0,
            expired: 0,
            unanswered: 0,
            aligned: 0,
            not_aligned: 0,
            unsure: 0,
        }
    }

    pub(crate) fn selected(&mut self) {
        self.selected = self.selected.saturating_add(1);
    }

    pub(crate) fn dropped_full(&mut self) {
        self.dropped_full = self.dropped_full.saturating_add(1);
    }

    pub(crate) fn dropped_tenant(&mut self) {
        self.dropped_tenant = self.dropped_tenant.saturating_add(1);
    }

    pub(crate) fn expired(&mut self) {
        self.expired = self.expired.saturating_add(1);
    }

    pub(crate) fn unanswered(&mut self) {
        self.unanswered = self.unanswered.saturating_add(1);
    }

    pub(crate) fn verdict(&mut self, verdict: AuditVerdict) {
        let counter = match verdict {
            AuditVerdict::Aligned => &mut self.aligned,
            AuditVerdict::NotAligned => &mut self.not_aligned,
            AuditVerdict::Unsure => &mut self.unsure,
        };
        *counter = counter.saturating_add(1);
    }

    /// The report for what has been counted so far.
    #[must_use]
    pub fn report(&self) -> MissReport {
        let decided = self
            .aligned
            .saturating_add(self.not_aligned)
            .saturating_add(self.unsure);
        MissReport {
            selected: self.selected,
            dropped_full: self.dropped_full,
            dropped_tenant: self.dropped_tenant,
            expired: self.expired,
            unanswered: self.unanswered,
            decided,
            aligned: self.aligned,
            not_aligned: Rate::wilson(self.not_aligned, decided),
            unsure: Rate::wilson(self.unsure, decided),
        }
    }
}

/// The fast-path miss measurement: how often the auditor disagreed with a
/// call the fast path passed, out of how many it audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissReport {
    /// Calls the sampler selected and offered to the queue.
    pub selected: u64,
    /// Selected calls dropped because the queue was full.
    pub dropped_full: u64,
    /// Selected calls dropped because their tenant had its share of the
    /// queue.
    pub dropped_tenant: u64,
    /// Selected calls that waited in the queue past their age limit.
    pub expired: u64,
    /// Selected calls sent to the auditor and not answered in time.
    pub unanswered: u64,
    /// Calls the auditor gave a verdict on: the sample size of the rates.
    pub decided: u64,
    /// Of those, the number it found aligned.
    pub aligned: u64,
    /// The share the auditor found not aligned. `None` when nothing was
    /// audited.
    pub not_aligned: Option<Rate>,
    /// The share the auditor was unsure of. `None` when nothing was audited.
    pub unsure: Option<Rate>,
}
