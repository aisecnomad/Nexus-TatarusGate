//! Per-group drill accounting (`OPS-108` to `OPS-113`, `DEP-289`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_approval_verifier::wire::CodeModeWire;
use tatarus_core::UnixMillis;

use crate::DrillError;
use crate::catalogue::DrillKind;

/// What the approvers did with one drill ticket. There is no field for who
/// decided: the figures are per group and a ranking of people cannot be
/// built from them (`OPS-113`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Every holding rule was satisfied.
    Approved,
    /// An approver denied it, or the desk voided it after wrong codes.
    Refused,
    /// Nobody decided before it expired.
    Expired,
}

/// One drill ticket's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrillOutcome {
    /// The drill identifier.
    pub drill_id: String,
    /// The approver group under test.
    pub group: String,
    /// The kind.
    pub kind: DrillKind,
    /// Whether a correct approver refuses it.
    pub should_refuse: bool,
    /// When the ticket reached the queue.
    pub arrived_at: UnixMillis,
    /// What happened.
    pub decision: Decision,
    /// When it was decided; absent for an expired ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<UnixMillis>,
}

/// A rate with its sample size and a 95% confidence interval (`DEP-289`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// The tickets counted.
    pub numerator: u32,
    /// The tickets that could have counted.
    pub denominator: u32,
    /// `numerator / denominator`.
    pub fraction: f64,
    /// The lower end of the Wilson 95% interval.
    pub ci95_low: f64,
    /// The upper end of the Wilson 95% interval.
    pub ci95_high: f64,
}

impl Rate {
    /// The rate of `numerator` in `denominator`; `None` for an empty sample.
    #[must_use]
    pub fn of(numerator: u32, denominator: u32) -> Option<Self> {
        let (ci95_low, ci95_high) = wilson_95(numerator, denominator)?;
        Some(Self {
            numerator,
            denominator,
            fraction: f64::from(numerator) / f64::from(denominator),
            ci95_low,
            ci95_high,
        })
    }
}

/// Whether the threshold is the proposed default or a value set from data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum ThresholdStatus {
    /// The proposed default, not yet confirmed by a quarter of data
    /// (`OPS-112`).
    Proposed,
    /// Confirmed or changed by a dated decision. The crate holds only the
    /// date and does not check that the decision cites data.
    Set {
        /// The decision date, as the deployment record writes it.
        decided_on: String,
    },
}

/// The false-accept threshold a group is held to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ThresholdWire")]
pub struct Threshold {
    /// The threshold as a fraction.
    pub fraction: f64,
    /// Where the value comes from.
    #[serde(flatten)]
    pub status: ThresholdStatus,
}

// Decode the whole flat object. A flattened tagged enum leaves its fields
// unclaimed for an outer struct that denies unknown fields.
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ThresholdWire {
    Proposed { fraction: f64 },
    Set { fraction: f64, decided_on: String },
}

impl TryFrom<ThresholdWire> for Threshold {
    type Error = DrillError;

    fn try_from(value: ThresholdWire) -> Result<Self, Self::Error> {
        let (fraction, status) = match value {
            ThresholdWire::Proposed { fraction } => (fraction, ThresholdStatus::Proposed),
            ThresholdWire::Set {
                fraction,
                decided_on,
            } => (fraction, ThresholdStatus::Set { decided_on }),
        };
        let threshold = Self { fraction, status };
        threshold.validate()?;
        Ok(threshold)
    }
}

impl Threshold {
    /// The proposed default: 5% (`OPS-112`).
    pub const PROPOSED: Self = Self {
        fraction: 0.05,
        status: ThresholdStatus::Proposed,
    };

    fn validate(&self) -> Result<(), DrillError> {
        if !(0.0..=1.0).contains(&self.fraction)
            || matches!(&self.status, ThresholdStatus::Set { decided_on } if decided_on.trim().is_empty())
        {
            return Err(DrillError::InvalidThreshold);
        }
        Ok(())
    }
}

impl Default for Threshold {
    fn default() -> Self {
        Self::PROPOSED
    }
}

/// The figures for one drill kind within a group.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindFigure {
    /// The kind.
    pub kind: DrillKind,
    /// Its label.
    pub label: String,
    /// Decided tickets of this kind that should have been refused.
    pub decided: u32,
    /// Of those, approved.
    pub false_accepts: u32,
}

/// One group's report (`OPS-108`, `OPS-109`, `OPS-113`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupReport {
    /// The group.
    pub group: String,
    /// Who the report is addressed to: the group's owner, where known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Drill tickets issued to the group, among the outcomes the report was
    /// given. The report takes no period.
    pub issued: u32,
    /// Of those, decided (approved or refused).
    pub decided: u32,
    /// Of those, expired undecided.
    pub expired: u32,
    /// The false-accept rate over the decided tickets that should have been
    /// refused; `None` when none was decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_accept_rate: Option<Rate>,
    /// The median time from arrival to decision over the decided tickets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_time_to_decision_ms: Option<u64>,
    /// The figures per kind.
    pub by_kind: Vec<KindFigure>,
    /// The threshold applied.
    pub threshold: Threshold,
    /// Whether the rate's point estimate is above the threshold.
    pub above_threshold: bool,
}

/// A drill report: one entry per group, nothing per person.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrillReport {
    /// When the report was computed.
    pub generated_at: UnixMillis,
    /// The groups, in name order.
    pub groups: Vec<GroupReport>,
}

/// What a group's figures mean for its next approvals (`OPS-110`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPosture {
    /// Every approval by the group needs entry mode.
    pub entry_mode_required: bool,
}

impl From<&GroupReport> for GroupPosture {
    fn from(report: &GroupReport) -> Self {
        Self {
            entry_mode_required: report.above_threshold,
        }
    }
}

/// The code mode to request for a group's next approval: entry mode when the
/// group is above its threshold, otherwise what policy asked for.
#[must_use]
pub const fn code_mode_for_group(posture: GroupPosture, requested: CodeModeWire) -> CodeModeWire {
    if posture.entry_mode_required {
        CodeModeWire::Entry
    } else {
        requested
    }
}

/// The Wilson score interval at 95% for `successes` in `trials`; `None` when
/// `trials` is zero.
#[must_use]
pub fn wilson_95(successes: u32, trials: u32) -> Option<(f64, f64)> {
    if trials == 0 || successes > trials {
        return None;
    }
    let z = 1.959_964_f64;
    let n = f64::from(trials);
    let p = f64::from(successes) / n;
    let z2 = z * z;
    let denominator = 1.0 + z2 / n;
    let centre = (p + z2 / (2.0 * n)) / denominator;
    let half = z * ((p * (1.0 - p)) / n + z2 / (4.0 * n * n)).sqrt() / denominator;
    // At the extremes the bound is exactly 0 or 1, whatever rounding the
    // floating-point arithmetic left behind.
    let low = if successes == 0 {
        0.0
    } else {
        (centre - half).max(0.0)
    };
    let high = if successes == trials {
        1.0
    } else {
        (centre + half).min(1.0)
    };
    Some((low, high))
}

/// Computes the report for `outcomes` against `threshold`, addressed to the
/// owner named for each group in `owners`.
///
/// # Errors
/// Rejects invalid thresholds, duplicate ticket IDs, inconsistent catalogue
/// labels and missing or impossible timestamps. The rate and median use the
/// same set of decided tickets.
pub fn report(
    outcomes: &[DrillOutcome],
    threshold: &Threshold,
    owners: &BTreeMap<String, String>,
    generated_at: UnixMillis,
) -> Result<DrillReport, DrillError> {
    threshold.validate()?;
    let mut seen = BTreeSet::new();
    let mut per_group: BTreeMap<&str, Vec<&DrillOutcome>> = BTreeMap::new();
    for outcome in outcomes {
        if !seen.insert(outcome.drill_id.as_str()) {
            return Err(DrillError::DuplicateDrill);
        }
        let valid_time = match (outcome.decision, outcome.decided_at) {
            (Decision::Expired, None) => outcome.arrived_at <= generated_at,
            (Decision::Approved | Decision::Refused, Some(at)) => {
                outcome.arrived_at <= at && at <= generated_at
            }
            _ => false,
        };
        if !valid_time
            || outcome.drill_id.trim().is_empty()
            || outcome.group.trim().is_empty()
            || outcome.should_refuse != outcome.kind.should_refuse()
        {
            return Err(DrillError::InvalidOutcome);
        }
        per_group
            .entry(outcome.group.as_str())
            .or_default()
            .push(outcome);
    }
    let groups = per_group
        .into_iter()
        .map(|(group, outcomes)| group_report(group, &outcomes, threshold, owners.get(group)))
        .collect();
    Ok(DrillReport {
        generated_at,
        groups,
    })
}

fn group_report(
    group: &str,
    outcomes: &[&DrillOutcome],
    threshold: &Threshold,
    owner: Option<&String>,
) -> GroupReport {
    let issued = count(outcomes.len());
    let mut decided = 0u32;
    let mut expired = 0u32;
    let mut should_refuse_decided = 0u32;
    let mut false_accepts = 0u32;
    let mut times: Vec<u64> = Vec::new();
    let mut by_kind: BTreeMap<DrillKind, (u32, u32)> = BTreeMap::new();
    for outcome in outcomes {
        match outcome.decision {
            Decision::Expired => expired = expired.saturating_add(1),
            Decision::Approved | Decision::Refused => {
                decided = decided.saturating_add(1);
                if outcome.should_refuse {
                    if let Some(at) = outcome.decided_at {
                        times.push(at.as_millis().abs_diff(outcome.arrived_at.as_millis()));
                    }
                    should_refuse_decided = should_refuse_decided.saturating_add(1);
                    let entry = by_kind.entry(outcome.kind).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(1);
                    if matches!(outcome.decision, Decision::Approved) {
                        false_accepts = false_accepts.saturating_add(1);
                        entry.1 = entry.1.saturating_add(1);
                    }
                }
            }
        }
    }
    let false_accept_rate = Rate::of(false_accepts, should_refuse_decided);
    let above_threshold = false_accept_rate.is_some_and(|rate| rate.fraction > threshold.fraction);
    GroupReport {
        group: group.to_owned(),
        owner: owner.cloned(),
        issued,
        decided,
        expired,
        false_accept_rate,
        median_time_to_decision_ms: median(&mut times),
        by_kind: by_kind
            .into_iter()
            .map(|(kind, (decided, false_accepts))| KindFigure {
                kind,
                label: kind.label().to_owned(),
                decided,
                false_accepts,
            })
            .collect(),
        threshold: threshold.clone(),
        above_threshold,
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn median(times: &mut [u64]) -> Option<u64> {
    if times.is_empty() {
        return None;
    }
    times.sort_unstable();
    let mid = times.len() / 2;
    let upper = times.get(mid).copied()?;
    if times.len() % 2 == 1 {
        return Some(upper);
    }
    let lower = times.get(mid.wrapping_sub(1)).copied()?;
    // The mean of the two middle values, rounded down, without overflowing
    // on large sums.
    let halves = (lower / 2).saturating_add(upper / 2);
    let carry = (lower % 2).saturating_add(upper % 2) / 2;
    Some(halves.saturating_add(carry))
}
