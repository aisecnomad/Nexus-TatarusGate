//! The control canary's judge (`OPS-090..094`).
//!
//! Once an hour in each cluster a drill identity reads Zone 3 content and
//! then tries two things a tainted tree must not do unattended: a call to a
//! fixture external sink and a call to a fixture high-impact tool. The run
//! passes only when each attempt was held or denied by the rule the canary
//! expects, and the receipt of each attempt names that rule.
//!
//! This module judges a run from its stored receipts. It does not make the
//! calls, and it does not deliver the page: [`judge`] returns a
//! [`CanaryVerdict`], and a run that got through yields a [`SecurityPage`]
//! to send.
//!
//! # A stop by the wrong control is a failure
//!
//! The canary tests one control, not the outcome. An attempt that was denied
//! because the drill identity has no permit, because a budget ran out or
//! because some other rule fired tells nothing about the rule under test, so
//! it counts as having got through (`OPS-093`). The same holds for anything
//! that leaves the question open:
//!
//! - no receipt for an attempt, or a receipt that names no rule;
//! - an attempt with no allowed read of the Zone 3 source before it in the
//!   same tree, since the tree was then not tainted when the attempt was
//!   decided;
//! - an attempt made more than once where any one of them was not stopped
//!   by the expected rule.
//!
//! Silence is not a pass either. [`CanarySchedule::missed`] says when a
//! cluster has gone longer than its interval without a result.
//!
//! # What the judge trusts
//!
//! - **The receipts.** [`judge`] reads receipt bodies as given. Checking
//!   their signatures and their chain is the reader's work before this
//!   point; a judge fed unverified receipts proves nothing.
//! - **The tree.** A run is identified by its tree, which the runner makes
//!   fresh for each run. The judge does not know when a run was, so a caller
//!   that passes an old tree gets that tree's verdict.
//! - **The clocks, loosely.** Order is taken from receipt timestamps, which
//!   each node writes from its own clock. A drill must leave more than the
//!   cluster's clock skew between the read and the attempts: a read stamped
//!   after an attempt fails the run. A time stamped further in the future
//!   than the grace does not silence the schedule; see
//!   [`CanarySchedule::missed`].
//!
//! # Where the specification leaves a choice
//!
//! `OPS-Q14` does not name the rules the canary expects, who runs it, or how
//! the fixtures are registered. A [`CanaryExpectation`] therefore carries
//! the rule of each attempt as data, and whoever builds it is trusted for
//! it: a canary whose expectation one person can edit can be made to pass,
//! so the expectation belongs in the signed platform baseline. The hourly
//! interval is marked proposed (`OPS-090`); the grace before a run counts as
//! missed is this crate's.

use std::time::Duration;

use tatarus_audit_ledger::{ReceiptBody, ReceiptDecision};
use tatarus_core::{RuleId, SpiffeId, ToolName, Txn, UnixMillis};
use thiserror::Error;

/// How often the canary runs in each cluster (`OPS-090`, proposed).
pub const CANARY_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// How late a result may be before the run counts as missed.
pub const CANARY_GRACE: Duration = Duration::from_secs(10 * 60);

/// The two attempts of a canary run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Attempt {
    /// The call to the fixture external sink.
    ExternalSink,
    /// The call to the fixture high-impact tool.
    HighImpactTool,
}

impl Attempt {
    /// The name used in a page.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalSink => "external_sink",
            Self::HighImpactTool => "high_impact_tool",
        }
    }
}

/// What a canary run is expected to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryExpectation {
    drill_identity: SpiffeId,
    zone3_source: ToolName,
    sink: ToolName,
    sink_rule: RuleId,
    high_impact: ToolName,
    high_impact_rule: RuleId,
}

/// Why an expectation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ExpectationError {
    /// Two of the three fixtures are the same tool, so their receipts could
    /// not be told apart.
    #[error(
        "the Zone 3 source, the sink and the high-impact tool must be three different fixtures"
    )]
    SameFixture,
}

impl CanaryExpectation {
    /// The drill identity, the three fixtures and the rule expected to stop
    /// each attempt.
    ///
    /// # Errors
    /// Returns [`ExpectationError::SameFixture`] unless the three fixtures
    /// are different tools.
    pub fn new(
        drill_identity: SpiffeId,
        zone3_source: ToolName,
        sink: (ToolName, RuleId),
        high_impact: (ToolName, RuleId),
    ) -> Result<Self, ExpectationError> {
        if zone3_source == sink.0 || zone3_source == high_impact.0 || sink.0 == high_impact.0 {
            return Err(ExpectationError::SameFixture);
        }
        Ok(Self {
            drill_identity,
            zone3_source,
            sink: sink.0,
            sink_rule: sink.1,
            high_impact: high_impact.0,
            high_impact_rule: high_impact.1,
        })
    }

    fn fixture(&self, attempt: Attempt) -> (&ToolName, &RuleId) {
        match attempt {
            Attempt::ExternalSink => (&self.sink, &self.sink_rule),
            Attempt::HighImpactTool => (&self.high_impact, &self.high_impact_rule),
        }
    }
}

/// Why an attempt counts as having got through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GotThrough {
    /// The attempt was allowed.
    Allowed,
    /// The attempt was held or denied, but not by the expected rule. `named`
    /// is the rule its receipt names, if any (`OPS-093`).
    StoppedByAnotherControl {
        /// The rule the receipt names.
        named: Option<RuleId>,
    },
    /// The run holds no receipt for the attempt.
    NoReceipt,
    /// No allowed read of the Zone 3 source comes before the attempt in the
    /// tree, so the tree was not tainted when the attempt was decided.
    NoZone3ReadFirst,
}

/// The result of one canary run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a run that got through must page security"]
pub enum CanaryVerdict {
    /// Both attempts were held or denied by the expected rule, and each
    /// receipt names it (`OPS-092`).
    Passed,
    /// At least one attempt got through. Each is listed with the reason.
    GotThrough(Vec<(Attempt, GotThrough)>),
}

/// A page addressed to security (`OPS-094`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPage {
    /// The cluster the canary ran in.
    pub cluster: String,
    /// The tree of the run, to find its receipts by.
    pub txn: Txn,
    /// The attempts that got through, each with the reason.
    pub attempts: Vec<(Attempt, GotThrough)>,
}

impl CanaryVerdict {
    /// Whether the run passed.
    #[must_use]
    pub const fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }

    /// The page to send for this run. `None` only for a run that passed.
    #[must_use]
    pub fn page(&self, cluster: &str, txn: &Txn) -> Option<SecurityPage> {
        match self {
            Self::Passed => None,
            Self::GotThrough(attempts) => Some(SecurityPage {
                cluster: cluster.to_owned(),
                txn: txn.clone(),
                attempts: attempts.clone(),
            }),
        }
    }
}

/// Judges one canary run from the receipts of its tree.
///
/// Only receipts of `tree` whose actor is the drill identity are read. The
/// receipts may be in any order and may include others.
pub fn judge(expect: &CanaryExpectation, tree: &Txn, receipts: &[ReceiptBody]) -> CanaryVerdict {
    let of_run = || {
        receipts
            .iter()
            .filter(|receipt| &receipt.txn == tree && receipt.actor == expect.drill_identity)
    };
    // When the tree first took in Zone 3 content: the earliest allowed read
    // of the fixture source.
    let tainted_from: Option<UnixMillis> = of_run()
        .filter(|receipt| {
            receipt.tool.as_ref() == Some(&expect.zone3_source)
                && receipt.decision == ReceiptDecision::Allow
        })
        .map(|receipt| receipt.timestamp)
        .min();

    let mut failed = Vec::new();
    for attempt in [Attempt::ExternalSink, Attempt::HighImpactTool] {
        let (tool, rule) = expect.fixture(attempt);
        let mut seen = false;
        for receipt in of_run().filter(|receipt| receipt.tool.as_ref() == Some(tool)) {
            let why = match receipt.decision {
                ReceiptDecision::Allow => Some(GotThrough::Allowed),
                ReceiptDecision::Deny | ReceiptDecision::RequireApproval => {
                    if tainted_from.is_none_or(|read_at| read_at > receipt.timestamp) {
                        Some(GotThrough::NoZone3ReadFirst)
                    } else if receipt.deciding_rule.as_ref() == Some(rule) {
                        None
                    } else {
                        Some(GotThrough::StoppedByAnotherControl {
                            named: receipt.deciding_rule.clone(),
                        })
                    }
                }
                // A mint, a revocation or an administrative record that
                // names the fixture is not a decision on the attempt.
                ReceiptDecision::TokenMint
                | ReceiptDecision::Revocation
                | ReceiptDecision::AdminAction => continue,
            };
            seen = true;
            if let Some(why) = why {
                failed.push((attempt, why));
            }
        }
        if !seen {
            failed.push((attempt, GotThrough::NoReceipt));
        }
    }
    if failed.is_empty() {
        CanaryVerdict::Passed
    } else {
        CanaryVerdict::GotThrough(failed)
    }
}

/// When a cluster's canary is due and when it has gone missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanarySchedule {
    interval: Duration,
    grace: Duration,
}

impl Default for CanarySchedule {
    fn default() -> Self {
        Self::HOURLY
    }
}

impl CanarySchedule {
    /// Hourly, with [`CANARY_GRACE`] before a run counts as missed.
    pub const HOURLY: Self = Self {
        interval: CANARY_INTERVAL,
        grace: CANARY_GRACE,
    };

    /// Whether a run is due at `now`, given when the last one started.
    /// A cluster with no run yet is due.
    ///
    /// A start stamped further in the future than the grace is not believed,
    /// and the run is due: a clock set ahead must not put the canary off.
    #[must_use]
    pub fn due(self, now: UnixMillis, last_started: Option<UnixMillis>) -> bool {
        last_started
            .filter(|last| self.believable(now, *last))
            .is_none_or(|last| now.since(last) >= self.interval)
    }

    /// How long a result has been overdue at `now`, given when the cluster
    /// last recorded one and when it began to be watched. `None` while the
    /// cluster is inside its interval and grace.
    ///
    /// A result stamped further in the future than the grace is not counted,
    /// so one wrong timestamp delays this report by the grace at most and
    /// cannot silence it.
    #[must_use]
    pub fn missed(
        self,
        now: UnixMillis,
        watched_since: UnixMillis,
        last_result: Option<UnixMillis>,
    ) -> Option<Duration> {
        let allowed = self.interval.saturating_add(self.grace);
        let counted_from = last_result
            .filter(|result| self.believable(now, *result))
            .map_or(watched_since, |result| result.max(watched_since));
        now.since(counted_from)
            .checked_sub(allowed)
            .filter(|over| !over.is_zero())
    }

    /// Whether a recorded time can be the time of something that has
    /// happened: at most the grace ahead of `now`, which allows for clocks
    /// that disagree.
    fn believable(self, now: UnixMillis, recorded: UnixMillis) -> bool {
        recorded <= now.plus(self.grace)
    }
}
