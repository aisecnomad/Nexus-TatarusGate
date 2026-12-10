//! Behaviour detection with fixed thresholds (`OBS-143..151`).
//!
//! A detector reads receipts off the request path and looks for five
//! patterns: runaway recursion, repeated identical tool calls, spikes in
//! denials, bulk reads and bursts of approval requests. It can raise an alert
//! and propose a revocation. It cannot enforce one.
//!
//! [`Detector`] is that detector as a state machine. It is given one
//! [`Observation`] at a time, with the time as an argument, and returns what
//! it found. It opens no socket, reads no clock and keeps no baseline: every
//! rule is a count inside a window, both fixed by [`Thresholds`], so the same
//! observations give the same findings on every run (`OBS-151`).
//!
//! The crate also holds the judge of the hourly control canary
//! ([`canary`], `OPS-090..094`), which reads the same receipts for a
//! different question: was a drill stopped by the rule it tests.
//!
//! # What the detector can and cannot do
//!
//! Its input is evidence an attacker can shape. A caller can provoke denials
//! on purpose, repeat a call, or flood the detector with distinct keys. So:
//!
//! - **It decides nothing on the request path.** Nothing here is asked
//!   before a call is allowed, and no enforcement component depends on this
//!   crate.
//! - **Its strongest output is a proposal.** A [`ProposedRevocation`] is a
//!   value that names a target and waits for a person. This crate has no
//!   dependency that can write a revocation entry, and a test keeps it so
//!   (`OBS-150`).
//! - **A proposal names the narrowest target.** It proposes revoking one
//!   delegation tree, never a workload, a user or a tenant, so the most a
//!   person approving a provoked proposal loses is that tree.
//! - **It is bounded and says when it is full.** Each rule tracks at most
//!   [`MAX_TRACKED_KEYS`] keys, each with at most its threshold of
//!   timestamps. When a rule's table is full a new key is not tracked and a
//!   [`Finding::Saturated`] says so, once per window. A flood of keys can
//!   blind the detector to new keys for one window; it cannot do so quietly.
//!
//! # Where the specification leaves a choice
//!
//! `OBS-Q21` gives no threshold, window or population for any pattern, and
//! does not say how long a proposal stands. The values in
//! [`Thresholds::RELEASE`] are this crate's, chosen against the platform's
//! own limits in [`tatarus_core::limits`], and they are meant to be changed
//! by a signed baseline, not learned.
//!
//! - **Runaway recursion** is counted as calls to an agent inside one tree.
//!   Enforcement already caps the depth of a chain at the hop ceiling, so a
//!   chain that keeps growing shows up as many agent-to-agent calls, allowed
//!   or denied, not as a depth.
//! - **Repeated identical calls** are keyed on the actor, the tool and the
//!   receipt's keyed hash of the arguments. The detector never sees an
//!   argument.
//! - **A spike in denials** and **a burst of approval requests** are keyed
//!   on the actor, the workload that sent the calls.
//! - **Bulk reads** are keyed on the tree's `sub`, the identity whose
//!   authority the reads used, and count allowed read-only calls. A receipt
//!   does not say how many records one call returned.
//! - **Which patterns propose.** Runaway recursion and repeated identical
//!   calls propose revoking the tree. The other three alert only: they are
//!   the ones a third party can most easily provoke.

pub mod canary;

pub use canary::{
    Attempt, CANARY_GRACE, CANARY_INTERVAL, CanaryExpectation, CanarySchedule, CanaryVerdict,
    ExpectationError, GotThrough, SecurityPage, judge,
};

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use tatarus_audit_ledger::{ReceiptBody, ReceiptDecision};
use tatarus_core::{Effect, Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis};
use thiserror::Error;

/// Keys one rule tracks at once.
pub const MAX_TRACKED_KEYS: usize = 65_536;

/// The largest count a threshold may ask for. It bounds what one key holds.
pub const MAX_THRESHOLD_COUNT: u32 = 4_096;

/// The longest window a threshold may use.
pub const MAX_THRESHOLD_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// What the enforcement point decided for an observed call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The call was allowed.
    Allowed,
    /// The call was denied.
    Denied,
    /// The call was held for a person's approval.
    HeldForApproval,
}

/// Facts about a call that its receipt does not carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFacts {
    /// The target tool's effect, from its Registry entry. Use
    /// [`Effect::from_recorded`] so that "not recorded" is not read as a
    /// read.
    pub effect: Effect,
    /// Whether the call was addressed to an agent, from the call's span.
    pub to_agent: bool,
}

/// One decided call, as the detector sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// When the call was decided.
    pub at: UnixMillis,
    /// The delegation tree.
    pub txn: Txn,
    /// The tree's originating principal.
    pub sub: Subject,
    /// The workload that sent the call.
    pub actor: SpiffeId,
    /// The tool called, if the call named one.
    pub tool: Option<ToolName>,
    /// The receipt's keyed hash of the arguments.
    pub arguments_keyed_hash: Sha256Digest,
    /// What was decided.
    pub decision: Decision,
    /// Whether the target tool changes nothing.
    pub read_only: bool,
    /// Whether the call was addressed to an agent.
    pub to_agent: bool,
}

impl Observation {
    /// Reads a stored receipt. `None` for a receipt that records no call
    /// decision: a token mint, a revocation or an administrative action.
    #[must_use]
    pub fn from_receipt(receipt: &ReceiptBody, facts: CallFacts) -> Option<Self> {
        let decision = match receipt.decision {
            ReceiptDecision::Allow => Decision::Allowed,
            ReceiptDecision::Deny => Decision::Denied,
            ReceiptDecision::RequireApproval => Decision::HeldForApproval,
            ReceiptDecision::TokenMint
            | ReceiptDecision::Revocation
            | ReceiptDecision::AdminAction => return None,
        };
        Some(Self {
            at: receipt.timestamp,
            txn: receipt.txn.clone(),
            sub: receipt.sub.clone(),
            actor: receipt.actor.clone(),
            tool: receipt.tool.clone(),
            arguments_keyed_hash: receipt.arguments_keyed_hash,
            decision,
            read_only: facts.effect == Effect::ReadOnly,
            to_agent: facts.to_agent,
        })
    }
}

/// The five patterns the detector looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Pattern {
    /// The agents of one tree keep calling one another (`OBS-144`).
    RunawayRecursion,
    /// One actor makes the same tool call with the same arguments
    /// (`OBS-145`).
    RepeatedIdenticalCall,
    /// One actor's calls are denied in a spike (`OBS-146`).
    DenialSpike,
    /// One identity reads in bulk (`OBS-147`).
    BulkReads,
    /// One actor raises approval requests in a burst (`OBS-148`).
    ApprovalBurst,
}

impl Pattern {
    /// Every pattern.
    pub const ALL: [Self; 5] = [
        Self::RunawayRecursion,
        Self::RepeatedIdenticalCall,
        Self::DenialSpike,
        Self::BulkReads,
        Self::ApprovalBurst,
    ];

    /// The name used in alerts and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunawayRecursion => "runaway_recursion",
            Self::RepeatedIdenticalCall => "repeated_identical_call",
            Self::DenialSpike => "denial_spike",
            Self::BulkReads => "bulk_reads",
            Self::ApprovalBurst => "approval_burst",
        }
    }
}

/// A fixed threshold: this many events of one key inside this window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    /// Events that raise the alert.
    pub count: u32,
    /// The window they must fall in.
    pub window: Duration,
}

/// The detector's rules. Every one is a fixed threshold (`OBS-151`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// Calls to an agent inside one tree.
    pub runaway_recursion: Threshold,
    /// The same call by one actor.
    pub repeated_identical_call: Threshold,
    /// Denials of one actor's calls.
    pub denial_spike: Threshold,
    /// Allowed read-only calls under one identity.
    pub bulk_reads: Threshold,
    /// Calls of one actor held for approval.
    pub approval_burst: Threshold,
    /// How long a proposed revocation stands before it lapses unanswered.
    pub proposal_stands_for: Duration,
}

impl Thresholds {
    /// The thresholds of the first release.
    ///
    /// Each sits below the limit enforcement applies to the same thing, so
    /// the alert comes before the limit does: a tree may make 200 calls
    /// ([`tatarus_core::limits::delegation::CALLS_PER_TREE`]) and an agent
    /// may ask for 12 approvals an hour
    /// ([`tatarus_core::limits::approval::REQUESTS_PER_AGENT_HOUR`]).
    pub const RELEASE: Self = Self {
        runaway_recursion: Threshold {
            count: 16,
            window: Duration::from_secs(5 * 60),
        },
        repeated_identical_call: Threshold {
            count: 20,
            window: Duration::from_secs(5 * 60),
        },
        denial_spike: Threshold {
            count: 30,
            window: Duration::from_secs(5 * 60),
        },
        bulk_reads: Threshold {
            count: 500,
            window: Duration::from_secs(10 * 60),
        },
        approval_burst: Threshold {
            count: 8,
            window: Duration::from_secs(10 * 60),
        },
        proposal_stands_for: Duration::from_secs(60 * 60),
    };

    /// The threshold of one pattern.
    #[must_use]
    pub const fn of(&self, pattern: Pattern) -> Threshold {
        match pattern {
            Pattern::RunawayRecursion => self.runaway_recursion,
            Pattern::RepeatedIdenticalCall => self.repeated_identical_call,
            Pattern::DenialSpike => self.denial_spike,
            Pattern::BulkReads => self.bulk_reads,
            Pattern::ApprovalBurst => self.approval_burst,
        }
    }

    fn validate(&self) -> Result<(), ThresholdError> {
        for pattern in Pattern::ALL {
            let threshold = self.of(pattern);
            if threshold.count == 0 || threshold.count > MAX_THRESHOLD_COUNT {
                return Err(ThresholdError::Count(pattern));
            }
            if threshold.window.is_zero() || threshold.window > MAX_THRESHOLD_WINDOW {
                return Err(ThresholdError::Window(pattern));
            }
        }
        if self.proposal_stands_for.is_zero() {
            return Err(ThresholdError::ProposalLife);
        }
        Ok(())
    }
}

/// Why a set of thresholds was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ThresholdError {
    /// A count of zero would alert on nothing happening, and one above
    /// [`MAX_THRESHOLD_COUNT`] would leave what a key holds unbounded.
    #[error("the count for {} must be between 1 and {MAX_THRESHOLD_COUNT}", .0.as_str())]
    Count(Pattern),
    /// The window is zero or longer than [`MAX_THRESHOLD_WINDOW`].
    #[error("the window for {} must be more than zero and at most a day", .0.as_str())]
    Window(Pattern),
    /// A proposal must stand for some time.
    #[error("a proposal must stand for more than zero time")]
    ProposalLife,
}

/// What an alert is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Watched {
    /// A delegation tree.
    Tree(Txn),
    /// One call: an actor, a tool and the keyed hash of the arguments.
    Call {
        /// The workload that sent the call.
        actor: SpiffeId,
        /// The tool.
        tool: ToolName,
        /// The receipt's keyed hash of the arguments.
        arguments_keyed_hash: Sha256Digest,
    },
    /// A workload.
    Actor(SpiffeId),
    /// An originating principal.
    Identity(Subject),
}

/// A pattern crossed its threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    /// The pattern.
    pub pattern: Pattern,
    /// What it was seen on.
    pub subject: Watched,
    /// The tree of the observation that crossed the threshold.
    pub txn: Txn,
    /// When the detector raised it.
    pub at: UnixMillis,
    /// The rule that fired.
    pub threshold: Threshold,
}

/// A revocation the detector proposes and a person decides (`OBS-149`).
///
/// It is a value. Nothing in this crate can act on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedRevocation {
    /// The tree to revoke.
    pub tree: Txn,
    /// The pattern behind the proposal.
    pub because: Pattern,
    /// When it was proposed.
    pub proposed_at: UnixMillis,
    /// When it lapses if nobody decides.
    pub stands_until: UnixMillis,
}

/// Something the detector found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A pattern crossed its threshold.
    Alert(Alert),
    /// The detector proposes revoking a tree. Always preceded by the alert
    /// that caused it.
    Proposal(ProposedRevocation),
    /// The table of this rule is full and a new key was not tracked. The
    /// rule may miss a pattern until old keys age out.
    Saturated {
        /// The rule.
        pattern: Pattern,
        /// When.
        at: UnixMillis,
    },
}

/// What the detector remembers about one key of one rule.
#[derive(Debug, Default)]
struct Track {
    /// Event times inside the window, oldest first, at most the threshold's
    /// count of them.
    times: VecDeque<UnixMillis>,
    /// When this key last raised an alert.
    alerted_at: Option<UnixMillis>,
}

/// One rule's table.
#[derive(Debug, Default)]
struct Rule {
    keys: BTreeMap<Watched, Track>,
    /// When this rule last said it was full.
    saturated_at: Option<UnixMillis>,
    /// When the table was last swept for keys that have aged out.
    swept_at: Option<UnixMillis>,
}

/// The behaviour detector.
///
/// See the [crate documentation](crate).
#[derive(Debug)]
pub struct Detector {
    thresholds: Thresholds,
    rules: BTreeMap<Pattern, Rule>,
    max_keys: usize,
}

impl Detector {
    /// A detector with these thresholds.
    ///
    /// # Errors
    /// Returns a [`ThresholdError`] for a threshold that is zero or out of
    /// range.
    pub fn new(thresholds: Thresholds) -> Result<Self, ThresholdError> {
        thresholds.validate()?;
        Ok(Self {
            thresholds,
            rules: BTreeMap::new(),
            max_keys: MAX_TRACKED_KEYS,
        })
    }

    /// Lowers the number of keys each rule tracks. Values above
    /// [`MAX_TRACKED_KEYS`] are taken as that.
    #[must_use]
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys.min(MAX_TRACKED_KEYS);
        self
    }

    /// Keys each rule tracks at most.
    #[must_use]
    pub const fn max_keys(&self) -> usize {
        self.max_keys
    }

    /// The thresholds in force.
    #[must_use]
    pub const fn thresholds(&self) -> &Thresholds {
        &self.thresholds
    }

    /// Keys the rule for `pattern` tracks now.
    #[must_use]
    pub fn tracked(&self, pattern: Pattern) -> usize {
        self.rules.get(&pattern).map_or(0, |rule| rule.keys.len())
    }

    /// Takes one observation, as of `now`.
    ///
    /// An observation dated after `now` is counted at `now`. One older than
    /// a rule's window is not counted by that rule.
    #[must_use = "the findings are the detector's only output"]
    pub fn observe(&mut self, now: UnixMillis, seen: &Observation) -> Vec<Finding> {
        let at = seen.at.min(now);
        let mut findings = Vec::new();
        for pattern in Pattern::ALL {
            let Some(key) = Self::key(pattern, seen) else {
                continue;
            };
            let threshold = self.thresholds.of(pattern);
            if !self.count(pattern, key.clone(), threshold, at, now, &mut findings) {
                continue;
            }
            findings.push(Finding::Alert(Alert {
                pattern,
                subject: key,
                txn: seen.txn.clone(),
                at: now,
                threshold,
            }));
            if Self::proposes(pattern) {
                findings.push(Finding::Proposal(ProposedRevocation {
                    tree: seen.txn.clone(),
                    because: pattern,
                    proposed_at: now,
                    stands_until: now.plus(self.thresholds.proposal_stands_for),
                }));
            }
        }
        findings
    }

    /// Drops every key whose events have all aged out as of `now`. The
    /// detector also does this itself when a table fills.
    pub fn prune(&mut self, now: UnixMillis) {
        for (pattern, rule) in &mut self.rules {
            let window = self.thresholds.of(*pattern).window;
            Self::sweep(rule, window, now);
        }
    }

    /// Whether a pattern's alert carries a proposal to revoke the tree.
    const fn proposes(pattern: Pattern) -> bool {
        matches!(
            pattern,
            Pattern::RunawayRecursion | Pattern::RepeatedIdenticalCall
        )
    }

    /// The key an observation counts under for a pattern, if it counts.
    fn key(pattern: Pattern, seen: &Observation) -> Option<Watched> {
        match pattern {
            Pattern::RunawayRecursion => seen.to_agent.then(|| Watched::Tree(seen.txn.clone())),
            Pattern::RepeatedIdenticalCall => seen.tool.as_ref().map(|tool| Watched::Call {
                actor: seen.actor.clone(),
                tool: tool.clone(),
                arguments_keyed_hash: seen.arguments_keyed_hash,
            }),
            Pattern::DenialSpike => {
                (seen.decision == Decision::Denied).then(|| Watched::Actor(seen.actor.clone()))
            }
            Pattern::BulkReads => (seen.decision == Decision::Allowed && seen.read_only)
                .then(|| Watched::Identity(seen.sub.clone())),
            Pattern::ApprovalBurst => (seen.decision == Decision::HeldForApproval)
                .then(|| Watched::Actor(seen.actor.clone())),
        }
    }

    /// Counts one event at `at` for `key` and says whether the key's alert
    /// is due.
    fn count(
        &mut self,
        pattern: Pattern,
        key: Watched,
        threshold: Threshold,
        at: UnixMillis,
        now: UnixMillis,
        findings: &mut Vec<Finding>,
    ) -> bool {
        let window = threshold.window;
        if now.since(at) >= window {
            // Too old to fall in any window that ends now.
            return false;
        }
        let limit = usize::try_from(threshold.count).unwrap_or(usize::MAX);
        let max_keys = self.max_keys;
        let rule = self.rules.entry(pattern).or_default();
        if !rule.keys.contains_key(&key) && rule.keys.len() >= max_keys {
            // Sweeping costs a pass over the table, so a full table is
            // swept at most once per window.
            if rule.swept_at.is_none_or(|swept| now.since(swept) >= window) {
                Self::sweep(rule, window, now);
                rule.swept_at = Some(now);
            }
            if rule.keys.len() >= max_keys {
                if rule
                    .saturated_at
                    .is_none_or(|said| now.since(said) >= window)
                {
                    rule.saturated_at = Some(now);
                    findings.push(Finding::Saturated { pattern, at: now });
                }
                return false;
            }
        }
        let track = rule.keys.entry(key).or_default();
        while track
            .times
            .front()
            .is_some_and(|oldest| now.since(*oldest) >= window)
        {
            track.times.pop_front();
        }
        // Receipts of several nodes arrive out of order: keep the times
        // sorted.
        let position = track.times.partition_point(|time| *time <= at);
        track.times.insert(position, at);
        while track.times.len() > limit {
            track.times.pop_front();
        }
        if track.times.len() < limit {
            return false;
        }
        // One alert per key per window, however long the pattern goes on.
        if track
            .alerted_at
            .is_some_and(|alerted| now.since(alerted) < window)
        {
            return false;
        }
        track.alerted_at = Some(now);
        true
    }

    /// Drops the keys of one rule that hold nothing inside the window. A
    /// key that alerted inside the window is kept, so that dropping it does
    /// not let it alert twice.
    fn sweep(rule: &mut Rule, window: Duration, now: UnixMillis) {
        rule.keys.retain(|_, track| {
            let live = track
                .times
                .back()
                .is_some_and(|newest| now.since(*newest) < window);
            let alerted = track
                .alerted_at
                .is_some_and(|alerted| now.since(alerted) < window);
            live || alerted
        });
    }
}
