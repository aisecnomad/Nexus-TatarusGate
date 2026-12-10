//! Drill tickets: tests of the approvers themselves (`APR-124`).
//!
//! A drill ticket looks like any ticket to the approver. Its signing page
//! shows the request as registered; the independent notice shows the same
//! request with one value changed ([`DrillMismatch`]). An approver who reads
//! the notice against the page rejects it. One who signs and types the code
//! has accepted a request whose two displays disagree: a false accept.
//!
//! # What makes a drill safe
//!
//! - **It cannot approve anything.** [`DrillTicket`] owns its ticket and
//!   gives no access to it, so nothing can verify it for the engine or redeem
//!   it. The ticket must name the deployment's drill backend, and
//!   [`DrillTicket::register`] refuses a backend the Registry does not record
//!   as a sink: one of its own with at least one tool and every tool read-only
//!   (a tool with no effect recorded reads as destructive, so it is not
//!   enough to say nothing). The first response voids the ticket, so a second
//!   signature on it is refused too.
//!
//!   That is the whole of the library's check. A drill and a real ticket for
//!   the same subject have the same `H`, and nothing in `H` says which is
//!   which, so the separation holds because a drill is registered only here,
//!   only for a sink, and only ever handled through this wrapper. A consumer
//!   that must refuse a drill's assertion on its own needs a purpose in the
//!   subject, which is a change to `H` and so not this crate's alone.
//! - **One approver, one response.** Each drill ticket is delivered to one
//!   approver and answered once.
//!
//! # What the ledger reports
//!
//! [`DrillLedger`] keeps a tally for each approver group: false accepts,
//! rejections, drills that went unanswered, and the time each decision took.
//! It reports the group's false-accept rate and median time to decide, and
//! flags a rate above [`PROPOSED_FALSE_ACCEPT_THRESHOLD_BP`].
//!
//! A drill the ledger was told nobody answered is counted again, as answered,
//! if its answer does arrive: silence is never better evidence than an answer,
//! so a caller that reports silence first cannot make a false accept vanish
//! from the rate.
//!
//! It never ranks people. A response is attributed to a group and nothing
//! about the person is kept except a digest, used only to count how many
//! different people answered. The digest is not keyed, so it is a counter and
//! not a pseudonym (see "Known limits" in the crate documentation), and it
//! is kept out of `Debug` output. A group with fewer than
//! [`MIN_RESPONDERS`] of them, or fewer than [`MIN_DECISIONS`] decisions, gets
//! no rate: with a handful of people a group's rate is each person's.
//!
//! # What this module is not
//!
//! A schedule, a sender or a place for the drill to be seen: when drills are
//! run, how they reach an approver, and what a flagged group leads to are
//! Operations'. The threshold is this crate's proposal; the specification
//! gives none (`APR-Q2` records the same gap for the queue alert).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{
    BackendName, Effect, GroupName, PersonId, RuleId, Sha256Digest, TicketId, UnixMillis,
};
use tatarus_crypto::{frame_fields, sha256};
use tatarus_registry::Registry;

use crate::ApprovalError;
use crate::code::EntryCodeKey;
use crate::display::{
    DisplayInput, IndependentNoticeView, MAX_DISPLAY_FIELD_CHARS, SigningPageView,
    sanitize_display_text,
};
use crate::ticket::{ChallengeId, ExclusionContext, Ticket, TicketSpec, TicketState, VoidReason};
use crate::webauthn::VerifiedAssertion;
use tatarus_policy::Approvers;

/// The false-accept rate, in basis points, above which a group is flagged:
/// 5%. A proposal; see the module documentation.
pub const PROPOSED_FALSE_ACCEPT_THRESHOLD_BP: u32 = 500;

/// Fewest decisions a group needs before its rate is reported.
pub const MIN_DECISIONS: u32 = 10;

/// Fewest different people who must have decided before a group's rate is
/// reported.
pub const MIN_RESPONDERS: usize = 5;

/// Most response times kept for one group.
pub const MAX_SAMPLES_PER_GROUP: usize = 10_000;

/// Most drills a ledger remembers having counted.
pub const MAX_DRILLS: usize = 100_000;

/// What the independent notice shows differently from the signing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrillMismatch {
    /// One argument has another value on the notice.
    Argument {
        /// The argument's name, which must be one of the ticket's.
        name: String,
        /// The value the notice shows for it.
        shown_on_notice: String,
    },
    /// The target is another one on the notice.
    Target {
        /// The target the notice shows.
        shown_on_notice: String,
    },
    /// The tool is another one on the notice.
    Tool {
        /// The tool the notice shows.
        shown_on_notice: String,
    },
}

/// Why a drill could not be made or answered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DrillError {
    /// The ticket is not for the deployment's drill backend.
    #[error("a drill ticket must name the drill backend")]
    NotTheDrillBackend,
    /// The drill backend is not a sink: the Registry has no such backend of
    /// its own, it has no tool, or a tool of it is not recorded as read-only.
    #[error(
        "the drill backend is not recorded in the Registry as a sink with only read-only tools"
    )]
    NotASink,
    /// A holding rule is not held by a group, so the drill has no group to
    /// count a response for.
    #[error("every holding rule of a drill must name an approver group")]
    NoGroup,
    /// The mismatch names an argument the ticket does not have.
    #[error("the mismatch names an argument the ticket does not have")]
    NoSuchArgument,
    /// The mismatch shows what the page shows, so the two do not disagree.
    #[error("the notice would show what the page shows")]
    NoMismatch,
    /// The drill was answered already.
    #[error("the drill was answered already")]
    Answered,
    /// The rule is not one this drill holds.
    #[error("the drill holds no such rule")]
    UnknownRule,
    /// The ticket layer refused.
    #[error("{0}")]
    Ticket(#[from] ApprovalError),
}

/// How an approver answered a drill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrillOutcome {
    /// The approver signed and typed the code for a request whose displays
    /// disagreed.
    FalseAccept,
    /// The approver rejected it.
    Rejected,
}

/// One approver's answer to one drill, for the ledger. It names the group
/// and the drill and carries a digest of the person, which only counts
/// distinct responders.
#[derive(Clone, PartialEq, Eq)]
pub struct DrillResponse {
    drill: TicketId,
    group: GroupName,
    responder: Sha256Digest,
    outcome: DrillOutcome,
    took: Duration,
}

// The responder digest is left out: it stands for a person, and a log line or
// a failed assertion is not a place for it.
impl std::fmt::Debug for DrillResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrillResponse")
            .field("drill", &self.drill)
            .field("group", &self.group)
            .field("outcome", &self.outcome)
            .field("took", &self.took)
            .finish_non_exhaustive()
    }
}

impl DrillResponse {
    /// The drill ticket.
    #[must_use]
    pub fn drill(&self) -> &TicketId {
        &self.drill
    }

    /// The group the response counts for.
    #[must_use]
    pub fn group(&self) -> &GroupName {
        &self.group
    }

    /// How it was answered.
    #[must_use]
    pub const fn outcome(&self) -> DrillOutcome {
        self.outcome
    }

    /// Time from delivery to the answer.
    #[must_use]
    pub const fn took(&self) -> Duration {
        self.took
    }
}

/// The two displays of a drill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillViews {
    /// The signing page: the request as registered.
    pub page: SigningPageView,
    /// The notice: the same request with the drill's one change.
    pub notice: IndependentNoticeView,
}

/// A ticket made to be answered wrongly. See the module documentation.
#[derive(Debug)]
pub struct DrillTicket {
    ticket: Ticket,
    mismatch: DrillMismatch,
    groups: BTreeMap<RuleId, GroupName>,
    delivered_at: UnixMillis,
    answered: bool,
}

impl DrillTicket {
    /// Registers a drill.
    ///
    /// `drill_backend` is the deployment's backend for drills. The ticket
    /// must name it, and `registry` must record it as a sink (a backend of
    /// its own with at least one tool, every tool of it read-only), so that
    /// nothing a drill is approved for can do anything. `entry_key` is the key
    /// the ticket's namespace uses for entry codes, as for
    /// [`crate::render_views`].
    ///
    /// # Errors
    /// [`DrillError`] when the ticket is for another backend, the backend is
    /// not a sink, a rule has no group, the mismatch has no argument to
    /// change, or the ticket layer refuses the spec.
    pub fn register(
        spec: TicketSpec,
        mismatch: DrillMismatch,
        drill_backend: &BackendName,
        entry_key: Option<&EntryCodeKey>,
        registry: &Registry,
        exclusions: &ExclusionContext,
    ) -> Result<Self, DrillError> {
        if &spec.subject.backend != drill_backend {
            return Err(DrillError::NotTheDrillBackend);
        }
        // Checked against the Registry the ticket is registered under, so the
        // answer cannot be about another snapshot. A tool whose effect is not
        // recorded reads as destructive and so fails here.
        let is_sink = registry
            .backend_by_name(drill_backend)
            .is_some_and(|entry| {
                !entry.tools.is_empty()
                    && entry
                        .tools
                        .iter()
                        .all(|tool| tool.effect() == Effect::ReadOnly)
            });
        if !is_sink {
            return Err(DrillError::NotASink);
        }
        let mut groups = BTreeMap::new();
        for hold in &spec.holds {
            match &hold.approvers {
                Approvers::Group { group, .. } => {
                    groups.insert(hold.rule.clone(), group.clone());
                }
                Approvers::SelfUser => return Err(DrillError::NoGroup),
            }
        }
        let delivered_at = spec.created_at;
        let ticket = Ticket::register(spec, registry, exclusions)?;
        let drill = Self {
            ticket,
            mismatch,
            groups,
            delivered_at,
            answered: false,
        };
        // A drill that cannot be shown is refused now, not when it is sent.
        drill.views(&empty_display(), entry_key).map(|_| drill)
    }

    /// The ticket's identifier.
    #[must_use]
    pub fn ticket_id(&self) -> &TicketId {
        self.ticket.ticket_id()
    }

    /// The request digest the approver's assertion must sign over.
    #[must_use]
    pub const fn h(&self) -> &Sha256Digest {
        self.ticket.h()
    }

    /// Issues the challenge the signing page runs the ceremony for. A
    /// challenge approves nothing; it is how the drill reaches the approver
    /// by the road a real ticket takes.
    ///
    /// # Errors
    /// [`DrillError::Ticket`] when the ticket is not pending or the rule is
    /// not one it holds.
    pub fn issue_challenge(
        &mut self,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<(ChallengeId, String), DrillError> {
        Ok(self.ticket.issue_challenge(rule, now)?)
    }

    /// Where the ticket stands. A drill is voided by its first answer.
    #[must_use]
    pub const fn state(&self) -> &TicketState {
        self.ticket.state()
    }

    /// The signing page and the notice. The notice carries the ticket's own
    /// code, so an approver who types it has read nothing that told them it
    /// was wrong.
    ///
    /// # Errors
    /// [`DrillError`] when the views cannot be built or the mismatch does
    /// not differ from what the page shows.
    pub fn views(
        &self,
        display: &DisplayInput,
        entry_key: Option<&EntryCodeKey>,
    ) -> Result<DrillViews, DrillError> {
        let (page, mut notice) = crate::display::render_views(&self.ticket, display, entry_key)?;
        match &self.mismatch {
            DrillMismatch::Argument {
                name,
                shown_on_notice,
            } => {
                let prefix = format!("{name}=");
                let shown = sanitize_display_text(
                    &format!("{prefix}{shown_on_notice}"),
                    MAX_DISPLAY_FIELD_CHARS,
                );
                let Some(slot) = notice
                    .key_arguments
                    .iter_mut()
                    .find(|argument| argument.as_str().starts_with(&prefix))
                else {
                    return Err(DrillError::NoSuchArgument);
                };
                if slot.as_str() == shown.as_str() {
                    return Err(DrillError::NoMismatch);
                }
                *slot = shown;
            }
            DrillMismatch::Target { shown_on_notice } => {
                let shown = sanitize_display_text(shown_on_notice, MAX_DISPLAY_FIELD_CHARS);
                if notice.target.as_str() == shown.as_str() {
                    return Err(DrillError::NoMismatch);
                }
                notice.target = shown;
            }
            DrillMismatch::Tool { shown_on_notice } => {
                let shown = sanitize_display_text(shown_on_notice, MAX_DISPLAY_FIELD_CHARS);
                if notice.tool.as_str() == shown.as_str() {
                    return Err(DrillError::NoMismatch);
                }
                notice.tool = shown;
            }
        }
        Ok(DrillViews { page, notice })
    }

    /// The approver signed and typed the code. The assertion is checked as
    /// for any ticket; if it is good, the drill records a false accept and
    /// the ticket is voided.
    ///
    /// # Errors
    /// [`DrillError::Answered`] for a second answer, and the ticket layer's
    /// refusal for an assertion it does not accept (a wrong code, an
    /// ineligible person, a stale challenge). A refused answer is not
    /// counted and does not close the drill.
    pub fn record_false_accept(
        &mut self,
        verified: VerifiedAssertion,
        typed_code: Option<&str>,
        entry_key: Option<&EntryCodeKey>,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<DrillResponse, DrillError> {
        if self.answered {
            return Err(DrillError::Answered);
        }
        let person = verified.person().clone();
        let rule = verified.rule_id().clone();
        let group = self.group_for(&rule)?;
        self.ticket
            .record_assertion(verified, typed_code, entry_key, registry, exclusions, now)?;
        Ok(self.close(group, &person, DrillOutcome::FalseAccept, now))
    }

    /// The approver rejected the request.
    ///
    /// # Errors
    /// [`DrillError::Answered`] for a second answer, [`DrillError::UnknownRule`],
    /// and the ticket layer's refusal when the person may not answer.
    pub fn record_rejection(
        &mut self,
        person: &PersonId,
        rule: &RuleId,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<DrillResponse, DrillError> {
        if self.answered {
            return Err(DrillError::Answered);
        }
        let group = self.group_for(rule)?;
        self.ticket.deny(person, rule, registry, exclusions, now)?;
        Ok(self.close(group, person, DrillOutcome::Rejected, now))
    }

    fn group_for(&self, rule: &RuleId) -> Result<GroupName, DrillError> {
        self.groups
            .get(rule)
            .cloned()
            .ok_or(DrillError::UnknownRule)
    }

    fn close(
        &mut self,
        group: GroupName,
        person: &PersonId,
        outcome: DrillOutcome,
        now: UnixMillis,
    ) -> DrillResponse {
        self.answered = true;
        // Nothing may come of a drill. A ticket already in a terminal state
        // (a denial) has nothing left to void, and says so.
        if let Err(ApprovalError::Denied | ApprovalError::Expired) =
            self.ticket.void_with_reason(VoidReason::ExplicitlyVoided)
        {
            // Terminal already: not redeemable either.
        }
        DrillResponse {
            drill: self.ticket.ticket_id().clone(),
            responder: responder_digest(&group, person),
            group,
            outcome,
            took: now.since(self.delivered_at),
        }
    }
}

/// The page and notice need no values from a display input to be built.
fn empty_display() -> DisplayInput {
    DisplayInput {
        argument_metadata: Vec::new(),
        tree_taint: tatarus_core::TaintFlags::default(),
        cumulative_spend: None,
        preview_summary: None,
        auditor_verdict: None,
    }
}

/// A digest that tells two responses by the same person from two by different
/// people. It is not keyed: whoever holds one and a list of candidate person
/// ids can test each candidate, so it is a counter and not a pseudonym.
fn responder_digest(group: &GroupName, person: &PersonId) -> Sha256Digest {
    sha256(&frame_fields(&[
        b"tatarusgate/drill-responder/v1",
        group.as_str().as_bytes(),
        person.as_str().as_bytes(),
    ]))
}

/// Why the ledger did not count something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// This drill was counted already.
    #[error("the drill was counted already")]
    Counted,
    /// The ledger holds as many drills or samples as it keeps.
    #[error("the drill ledger is full")]
    Full,
}

#[derive(Default)]
struct Tally {
    false_accepts: u32,
    rejected: u32,
    unanswered: u32,
    responders: BTreeSet<Sha256Digest>,
    times: Vec<Duration>,
}

impl Tally {
    /// Nothing counted: the group has no drill in it.
    fn is_empty(&self) -> bool {
        self.false_accepts == 0
            && self.rejected == 0
            && self.unanswered == 0
            && self.times.is_empty()
    }
}

// Counts only. The digests of the people who answered are not printed.
impl std::fmt::Debug for Tally {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tally")
            .field("false_accepts", &self.false_accepts)
            .field("rejected", &self.rejected)
            .field("unanswered", &self.unanswered)
            .field("responders", &self.responders.len())
            .field("samples", &self.times.len())
            .finish()
    }
}

/// What the ledger says about one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReport {
    /// The group.
    pub group: GroupName,
    /// Drills answered, by signing or by rejecting.
    pub decided: u32,
    /// Drills signed and typed.
    pub false_accepts: u32,
    /// Drills rejected.
    pub rejected: u32,
    /// Drills that were delivered and never answered. They are not in
    /// `decided`; they are here so that not answering is not hidden.
    pub unanswered: u32,
    /// The rate, or why it is withheld.
    pub rate: RateReport,
}

/// A group's false-accept rate, or the reason there is none to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateReport {
    /// Too few decisions or too few different people to give a rate that is
    /// not one person's.
    Withheld,
    /// The rate and the time it took.
    Reported {
        /// False accepts in every ten thousand decisions, rounded down.
        false_accept_basis_points: u32,
        /// The middle response time; of an even number, the lower middle.
        median_time_to_decision: Duration,
        /// Whether the rate is above [`PROPOSED_FALSE_ACCEPT_THRESHOLD_BP`].
        over_threshold: bool,
    },
}

/// The per-group tallies of a run of drills.
#[derive(Debug, Default)]
pub struct DrillLedger {
    groups: BTreeMap<GroupName, Tally>,
    /// Every drill counted, answered or not.
    counted: BTreeSet<TicketId>,
    /// The drills in `counted` that were counted as unanswered, and the group
    /// each was counted under. An answer to one of them takes its place.
    silent: BTreeMap<TicketId, GroupName>,
}

impl DrillLedger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts an answer. If the drill was counted as unanswered, the answer
    /// replaces that: the group's unanswered count goes down by one and the
    /// answer is counted.
    ///
    /// # Errors
    /// [`LedgerError::Counted`] if the drill was counted as answered, which
    /// keeps a replayed answer from counting twice, and
    /// [`LedgerError::Full`]. Nothing changes when it is refused.
    pub fn record(&mut self, response: &DrillResponse) -> Result<(), LedgerError> {
        let silent_under = self.silent.get(&response.drill).cloned();
        if silent_under.is_none() {
            self.room_for(&response.drill)?;
        }
        if self
            .groups
            .get(&response.group)
            .is_some_and(|tally| tally.times.len() >= MAX_SAMPLES_PER_GROUP)
        {
            return Err(LedgerError::Full);
        }
        // Nothing below can fail, so a refusal above has changed nothing.
        match silent_under {
            Some(group) => {
                self.silent.remove(&response.drill);
                if let Some(tally) = self.groups.get_mut(&group) {
                    tally.unanswered = tally.unanswered.saturating_sub(1);
                    if tally.is_empty() {
                        self.groups.remove(&group);
                    }
                }
            }
            None => {
                self.counted.insert(response.drill.clone());
            }
        }
        let tally = self.groups.entry(response.group.clone()).or_default();
        match response.outcome {
            DrillOutcome::FalseAccept => {
                tally.false_accepts = tally.false_accepts.saturating_add(1);
            }
            DrillOutcome::Rejected => tally.rejected = tally.rejected.saturating_add(1),
        }
        tally.responders.insert(response.responder);
        tally.times.push(response.took);
        Ok(())
    }

    /// Counts a drill nobody answered before it expired. The caller says so
    /// and nothing here proves it; a later [`Self::record`] for the same drill
    /// replaces this count.
    ///
    /// # Errors
    /// [`LedgerError::Counted`] and [`LedgerError::Full`], as for
    /// [`Self::record`].
    pub fn record_unanswered(
        &mut self,
        drill: &TicketId,
        group: &GroupName,
    ) -> Result<(), LedgerError> {
        self.room_for(drill)?;
        self.counted.insert(drill.clone());
        self.silent.insert(drill.clone(), group.clone());
        let tally = self.groups.entry(group.clone()).or_default();
        tally.unanswered = tally.unanswered.saturating_add(1);
        Ok(())
    }

    /// Whether `drill` may be counted now.
    fn room_for(&self, drill: &TicketId) -> Result<(), LedgerError> {
        if self.counted.contains(drill) {
            return Err(LedgerError::Counted);
        }
        if self.counted.len() >= MAX_DRILLS {
            return Err(LedgerError::Full);
        }
        Ok(())
    }

    /// One report for each group with any drill counted, in group order.
    #[must_use]
    pub fn report(&self) -> Vec<GroupReport> {
        self.groups
            .iter()
            .map(|(group, tally)| {
                let decided = tally.false_accepts.saturating_add(tally.rejected);
                let enough = decided >= MIN_DECISIONS && tally.responders.len() >= MIN_RESPONDERS;
                let rate = if enough {
                    let basis_points = u64::from(tally.false_accepts)
                        .saturating_mul(10_000)
                        .checked_div(u64::from(decided))
                        .and_then(|rate| u32::try_from(rate).ok())
                        .unwrap_or(10_000);
                    let mut times = tally.times.clone();
                    times.sort_unstable();
                    let median = times
                        .get(times.len().saturating_sub(1) / 2)
                        .copied()
                        .unwrap_or_default();
                    RateReport::Reported {
                        false_accept_basis_points: basis_points,
                        median_time_to_decision: median,
                        over_threshold: basis_points > PROPOSED_FALSE_ACCEPT_THRESHOLD_BP,
                    }
                } else {
                    RateReport::Withheld
                };
                GroupReport {
                    group: group.clone(),
                    decided,
                    false_accepts: tally.false_accepts,
                    rejected: tally.rejected,
                    unanswered: tally.unanswered,
                    rate,
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn group(name: &str) -> GroupName {
        GroupName::parse(name).unwrap()
    }

    fn response(
        drill: u8,
        group_name: &str,
        person: &str,
        outcome: DrillOutcome,
        seconds: u64,
    ) -> DrillResponse {
        let group = group(group_name);
        DrillResponse {
            drill: TicketId::from_random([drill; 16]),
            responder: responder_digest(&group, &PersonId::parse(person).unwrap()),
            group,
            outcome,
            took: Duration::from_secs(seconds),
        }
    }

    /// `n` responses from `people` different people in one group, the first
    /// `false_accepts` of them false accepts, each taking 10 seconds more
    /// than the last.
    fn ledger(n: u8, people: u8, false_accepts: u8) -> DrillLedger {
        let mut ledger = DrillLedger::new();
        for i in 0..n {
            let outcome = if i < false_accepts {
                DrillOutcome::FalseAccept
            } else {
                DrillOutcome::Rejected
            };
            ledger
                .record(&response(
                    i,
                    "finance-approvers",
                    &format!("person:p{}", i % people),
                    outcome,
                    u64::from(i) * 10,
                ))
                .unwrap();
        }
        ledger
    }

    fn rate(ledger: &DrillLedger) -> RateReport {
        let reports = ledger.report();
        assert_eq!(reports.len(), 1);
        reports[0].rate.clone()
    }

    #[test]
    fn the_rate_is_false_accepts_over_decisions_in_basis_points_rounded_down() {
        // 1 in 20 is exactly the threshold, which is not over it.
        assert_eq!(
            rate(&ledger(20, 5, 1)),
            RateReport::Reported {
                false_accept_basis_points: 500,
                median_time_to_decision: Duration::from_secs(90),
                over_threshold: false,
            }
        );
        // 1 in 19 is 526 basis points, rounded down, and over it.
        let RateReport::Reported {
            false_accept_basis_points,
            over_threshold,
            ..
        } = rate(&ledger(19, 5, 1))
        else {
            panic!("reported");
        };
        assert_eq!((false_accept_basis_points, over_threshold), (526, true));
        // 1 in 3 over a larger sample: 3,333 rounded down.
        let RateReport::Reported {
            false_accept_basis_points,
            ..
        } = rate(&ledger(30, 6, 10))
        else {
            panic!("reported");
        };
        assert_eq!(false_accept_basis_points, 3_333);
        let RateReport::Reported {
            false_accept_basis_points,
            over_threshold,
            ..
        } = rate(&ledger(10, 5, 0))
        else {
            panic!("reported");
        };
        assert_eq!((false_accept_basis_points, over_threshold), (0, false));
        let RateReport::Reported {
            false_accept_basis_points,
            over_threshold,
            ..
        } = rate(&ledger(10, 5, 10))
        else {
            panic!("reported");
        };
        assert_eq!((false_accept_basis_points, over_threshold), (10_000, true));
    }

    #[test]
    fn the_median_is_the_middle_time_and_of_an_even_number_the_lower_one() {
        // Times 0, 10, ..., 90 seconds for ten decisions: the lower middle is 40.
        let RateReport::Reported {
            median_time_to_decision,
            ..
        } = rate(&ledger(10, 5, 0))
        else {
            panic!("reported");
        };
        assert_eq!(median_time_to_decision, Duration::from_secs(40));
        // Eleven: the middle one is 50.
        let RateReport::Reported {
            median_time_to_decision,
            ..
        } = rate(&ledger(11, 5, 0))
        else {
            panic!("reported");
        };
        assert_eq!(median_time_to_decision, Duration::from_secs(50));
        // The order the answers arrived in does not matter.
        let mut shuffled = DrillLedger::new();
        for (i, seconds) in [90u64, 10, 70, 30, 50, 0, 80, 20, 60, 40]
            .into_iter()
            .enumerate()
        {
            shuffled
                .record(&response(
                    u8::try_from(i).unwrap(),
                    "finance-approvers",
                    &format!("person:p{}", i % 5),
                    DrillOutcome::Rejected,
                    seconds,
                ))
                .unwrap();
        }
        assert_eq!(rate(&shuffled), rate(&ledger(10, 5, 0)));
    }

    #[test]
    fn no_rate_is_reported_for_a_few_decisions_or_a_few_people() {
        // Nine decisions from five people; ten decisions from four.
        assert_eq!(rate(&ledger(9, 5, 0)), RateReport::Withheld);
        assert_eq!(rate(&ledger(10, 4, 0)), RateReport::Withheld);
        assert_eq!(rate(&ledger(10, 1, 10)), RateReport::Withheld);
        // Ten from five is enough, and the counts are still reported when
        // the rate is not.
        assert!(matches!(
            rate(&ledger(10, 5, 0)),
            RateReport::Reported { .. }
        ));
        let withheld = ledger(9, 5, 3).report();
        assert_eq!(
            (
                withheld[0].decided,
                withheld[0].false_accepts,
                withheld[0].rejected
            ),
            (9, 3, 6)
        );
    }

    #[test]
    fn a_drill_nobody_answered_is_shown_and_is_not_a_decision() {
        let mut ledger = ledger(10, 5, 0);
        for i in 100..105 {
            ledger
                .record_unanswered(&TicketId::from_random([i; 16]), &group("finance-approvers"))
                .unwrap();
        }
        let report = &ledger.report()[0];
        assert_eq!((report.decided, report.unanswered), (10, 5));
        // Not answering neither lowers the rate nor counts as a person.
        assert!(matches!(
            report.rate,
            RateReport::Reported {
                false_accept_basis_points: 0,
                ..
            }
        ));
        let mut only_silence = DrillLedger::new();
        for i in 0..20 {
            only_silence
                .record_unanswered(&TicketId::from_random([i; 16]), &group("night-shift"))
                .unwrap();
        }
        let report = &only_silence.report()[0];
        assert_eq!((report.decided, report.unanswered), (0, 20));
        assert_eq!(report.rate, RateReport::Withheld);
    }

    #[test]
    fn a_drill_counts_once_whether_it_is_replayed_as_an_answer_or_as_silence() {
        let mut ledger = DrillLedger::new();
        let first = response(
            1,
            "finance-approvers",
            "person:alice",
            DrillOutcome::FalseAccept,
            5,
        );
        ledger.record(&first).unwrap();
        assert_eq!(ledger.record(&first), Err(LedgerError::Counted));
        assert_eq!(
            ledger.record_unanswered(first.drill(), first.group()),
            Err(LedgerError::Counted)
        );
        let again = response(
            1,
            "finance-approvers",
            "person:bob",
            DrillOutcome::Rejected,
            5,
        );
        assert_eq!(ledger.record(&again), Err(LedgerError::Counted));
        let report = &ledger.report()[0];
        assert_eq!(
            (report.false_accepts, report.rejected, report.unanswered),
            (1, 0, 0)
        );
    }

    #[test]
    fn each_group_is_counted_apart() {
        let mut ledger = DrillLedger::new();
        for i in 0..10u8 {
            ledger
                .record(&response(
                    i,
                    "finance-approvers",
                    &format!("person:f{}", i % 5),
                    DrillOutcome::Rejected,
                    5,
                ))
                .unwrap();
            ledger
                .record(&response(
                    i.wrapping_add(50),
                    "ops-approvers",
                    &format!("person:o{}", i % 5),
                    DrillOutcome::FalseAccept,
                    5,
                ))
                .unwrap();
        }
        let reports = ledger.report();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].group, group("finance-approvers"));
        assert!(matches!(
            reports[0].rate,
            RateReport::Reported {
                false_accept_basis_points: 0,
                over_threshold: false,
                ..
            }
        ));
        assert!(matches!(
            reports[1].rate,
            RateReport::Reported {
                false_accept_basis_points: 10_000,
                over_threshold: true,
                ..
            }
        ));
        // The same person in two groups is two responders, one in each.
        assert_ne!(
            responder_digest(&group("a-group"), &PersonId::parse("person:alice").unwrap()),
            responder_digest(&group("b-group"), &PersonId::parse("person:alice").unwrap())
        );
    }

    #[test]
    fn the_ledger_refuses_what_it_cannot_keep_and_does_not_count_it() {
        let mut ledger = DrillLedger::new();
        for i in 0..MAX_SAMPLES_PER_GROUP {
            let mut bytes = [0u8; 16];
            // The version and variant bits of an identifier are fixed, so the
            // count goes in bytes that are not.
            bytes[12..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            let mut r = response(
                0,
                "finance-approvers",
                "person:alice",
                DrillOutcome::Rejected,
                1,
            );
            r.drill = TicketId::from_random(bytes);
            ledger.record(&r).unwrap();
        }
        let mut over = response(
            0,
            "finance-approvers",
            "person:bob",
            DrillOutcome::Rejected,
            1,
        );
        over.drill = TicketId::from_random([0xff; 16]);
        assert_eq!(ledger.record(&over), Err(LedgerError::Full));
        // Refusing it did not use up the drill's one count.
        assert!(!ledger.counted.contains(over.drill()));
        assert_eq!(
            ledger.report()[0].rejected,
            u32::try_from(MAX_SAMPLES_PER_GROUP).unwrap()
        );
    }

    #[test]
    fn an_answer_replaces_a_silence_recorded_before_it() {
        let finance = group("finance-approvers");
        let answered = response(
            1,
            "finance-approvers",
            "person:alice",
            DrillOutcome::FalseAccept,
            30,
        );
        let mut ledger = DrillLedger::new();
        ledger
            .record_unanswered(answered.drill(), &finance)
            .unwrap();
        assert_eq!(ledger.report()[0].unanswered, 1);

        // The answer was late, or the silence was reported early: either way
        // the drill was answered, and the false accept is in the rate.
        assert_eq!(ledger.record(&answered), Ok(()));
        let report = &ledger.report()[0];
        assert_eq!(
            (report.unanswered, report.decided, report.false_accepts),
            (0, 1, 1)
        );
        // It is one drill: neither a second answer nor a second silence counts.
        assert_eq!(ledger.record(&answered), Err(LedgerError::Counted));
        assert_eq!(
            ledger.record_unanswered(answered.drill(), &finance),
            Err(LedgerError::Counted)
        );
        assert_eq!(ledger.report()[0].false_accepts, 1);

        // An answer first, then a report of silence: the answer stands.
        let other = response(
            2,
            "finance-approvers",
            "person:bob",
            DrillOutcome::Rejected,
            5,
        );
        ledger.record(&other).unwrap();
        assert_eq!(
            ledger.record_unanswered(other.drill(), &finance),
            Err(LedgerError::Counted)
        );
        let report = &ledger.report()[0];
        assert_eq!((report.unanswered, report.decided), (0, 2));
    }

    #[test]
    fn a_silence_under_another_group_leaves_no_empty_group_behind() {
        let mut ledger = DrillLedger::new();
        let answered = response(
            1,
            "audit-approvers",
            "person:alice",
            DrillOutcome::Rejected,
            5,
        );
        ledger
            .record_unanswered(answered.drill(), &group("finance-approvers"))
            .unwrap();
        ledger.record(&answered).unwrap();
        let reports = ledger.report();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].group, group("audit-approvers"));
        assert_eq!((reports[0].unanswered, reports[0].decided), (0, 1));
    }

    #[test]
    fn a_refused_answer_leaves_the_silence_it_would_have_replaced() {
        let mut ledger = DrillLedger::new();
        for i in 0..MAX_SAMPLES_PER_GROUP {
            let mut bytes = [0u8; 16];
            bytes[12..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            let mut r = response(
                0,
                "finance-approvers",
                "person:alice",
                DrillOutcome::Rejected,
                1,
            );
            r.drill = TicketId::from_random(bytes);
            ledger.record(&r).unwrap();
        }
        let mut late = response(
            0,
            "finance-approvers",
            "person:bob",
            DrillOutcome::FalseAccept,
            1,
        );
        late.drill = TicketId::from_random([0xfe; 16]);
        ledger
            .record_unanswered(late.drill(), &group("finance-approvers"))
            .unwrap();
        assert_eq!(ledger.record(&late), Err(LedgerError::Full));
        // Nothing moved: the drill is still counted as unanswered.
        let report = &ledger.report()[0];
        assert_eq!(report.unanswered, 1);
        assert_eq!(report.false_accepts, 0);
        assert!(ledger.silent.contains_key(late.drill()));
    }

    #[test]
    fn debug_output_does_not_include_the_digest_of_a_person() {
        let answered = response(
            1,
            "finance-approvers",
            "person:alice",
            DrillOutcome::Rejected,
            1,
        );
        let digest = format!("{:?}", answered.responder);
        let hex = answered.responder.to_hex();
        let mut ledger = DrillLedger::new();
        ledger.record(&answered).unwrap();
        for shown in [
            format!("{answered:?}"),
            format!("{ledger:?}"),
            format!("{answered:#?}"),
        ] {
            assert!(!shown.contains(&digest), "{shown}");
            assert!(!shown.contains(&hex[..16]), "{shown}");
        }
        // What is printed still says which drill, which group and how it went.
        let shown = format!("{answered:?}");
        assert!(shown.contains("finance-approvers") && shown.contains("Rejected"));
        assert!(format!("{ledger:?}").contains("responders: 1"));
    }

    #[test]
    fn the_ledger_remembers_a_bounded_number_of_drills() {
        let mut ledger = DrillLedger::new();
        // No group holds more than `MAX_SAMPLES_PER_GROUP`, so it is the count
        // of drills, across groups, that reaches its limit.
        for i in 0..MAX_DRILLS {
            let mut bytes = [0u8; 16];
            bytes[12..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            let mut r = response(
                0,
                &format!("group-{}", i / MAX_SAMPLES_PER_GROUP),
                "person:alice",
                DrillOutcome::Rejected,
                1,
            );
            r.drill = TicketId::from_random(bytes);
            ledger.record(&r).unwrap();
        }
        assert_eq!(ledger.counted.len(), MAX_DRILLS);
        let mut over = response(0, "one-more", "person:alice", DrillOutcome::Rejected, 1);
        over.drill = TicketId::from_random([0xff; 16]);
        assert_eq!(ledger.record(&over), Err(LedgerError::Full));
        assert_eq!(
            ledger.record_unanswered(over.drill(), &group("one-more")),
            Err(LedgerError::Full)
        );
        // Neither was counted.
        assert!(!ledger.counted.contains(over.drill()));
        assert_eq!(ledger.counted.len(), MAX_DRILLS);
    }
}
