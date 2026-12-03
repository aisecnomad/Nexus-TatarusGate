//! Taint: what a delegation tree has read, and the rules it triggers (spec:
//! *Data protection*, taint; principle 9 "state fails safe").
//!
//! Flags only accumulate. A tree that has read Z3 content and sensitive data
//! cannot send to an external sink without a person's approval (exfiltration
//! rule). A tree that has read Z3 content needs approval for every state
//! change except additive writes inside the task's own records by an L3+
//! agent (mutation rule). A missing, older or unreachable taint record counts
//! as fully tainted.

use std::collections::BTreeSet;

/// Taint flags and labels of one tree. Monotonic: [`Taint::merge`] only adds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Taint {
    /// The tree has taken in Z3 content.
    pub untrusted_content: bool,
    /// The tree has read sensitive data.
    pub sensitive_data: bool,
    /// Data classes read (`pii`, `mnpi`, `pci`, ...).
    pub data_classes: BTreeSet<String>,
    /// Compartments read (deal codes, projects).
    pub compartments: BTreeSet<String>,
    /// Information-barrier sides touched.
    pub barrier_sides: BTreeSet<String>,
}

impl Taint {
    /// Clean state: only the Token Service may open a tree with this.
    #[must_use]
    pub fn clean() -> Self {
        Self::default()
    }

    /// The fail-safe state used when the record is missing, older than the
    /// authoritative watermark, unsigned or unreachable.
    #[must_use]
    pub fn assume_worst() -> Self {
        Self {
            untrusted_content: true,
            sensitive_data: true,
            ..Self::default()
        }
    }

    /// Adds `other`; nothing is ever removed.
    pub fn merge(&mut self, other: &Self) {
        self.untrusted_content |= other.untrusted_content;
        self.sensitive_data |= other.sensitive_data;
        self.data_classes.extend(other.data_classes.iter().cloned());
        self.compartments.extend(other.compartments.iter().cloned());
        self.barrier_sides
            .extend(other.barrier_sides.iter().cloned());
    }

    /// Whether `self` contains everything in `other` (a valid successor).
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        (self.untrusted_content || !other.untrusted_content)
            && (self.sensitive_data || !other.sensitive_data)
            && self.data_classes.is_superset(&other.data_classes)
            && self.compartments.is_superset(&other.compartments)
            && self.barrier_sides.is_superset(&other.barrier_sides)
    }
}

/// A taint copy read from a store, with the version it was written at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintCopy {
    /// Flags as recorded.
    pub taint: Taint,
    /// Watermark version of this copy.
    pub version: u64,
    /// Whether the record's node signature verified.
    pub signature_valid: bool,
}

/// The taint to decide with, given what a fast store returned and the
/// authoritative watermark version. Missing, unsigned or older ⇒ worst case.
#[must_use]
pub fn effective_taint(copy: Option<&TaintCopy>, authoritative_version: u64) -> Taint {
    match copy {
        Some(c) if c.signature_valid && c.version >= authoritative_version => c.taint.clone(),
        _ => Taint::assume_worst(),
    }
}

/// High-impact action classes (spec: *Authorization and policy*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionClass {
    /// Code execution.
    CodeExecution,
    /// Money movement.
    FinancialTransaction,
    /// Production filesystem.
    ProductionFilesystem,
    /// Production database.
    ProductionDatabase,
    /// Data leaving the organisation.
    ExternalSink,
}

/// Declared effect of a tool (from the Registry, never from the tool server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// Reads only.
    ReadOnly,
    /// Adds records without changing or removing existing ones.
    Additive,
    /// Changes or removes state. Unknown effects are treated as this.
    Destructive,
}

/// Agent autonomy level L1–L5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Autonomy {
    /// Read-only tools.
    L1,
    /// Read-only tools.
    L2,
    /// Writes within ownership checks.
    L3,
    /// May request destructive actions.
    L4,
    /// May request destructive actions.
    L5,
}

/// What a call is, for taint rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFacts {
    /// Action classes from the Registry (empty for internal records). A tool
    /// with no reviewed class is passed as every class by the caller.
    pub classes: BTreeSet<ActionClass>,
    /// Registry effect.
    pub effect: Effect,
    /// The target record lies in the task's starting record set.
    pub record_in_task_scope: bool,
    /// The target is an internal record (not a high-impact class).
    pub internal_record: bool,
    /// Autonomy of the calling agent.
    pub autonomy: Autonomy,
}

/// Which taint rule holds a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintRule {
    /// Z3 intake plus sensitive data, sending to an external sink.
    Exfiltration,
    /// Z3 intake, changing state.
    Mutation,
    /// Static floor: the agent's tools combine an untrusted source, a
    /// sensitive source and an external sink, and live taint is unavailable.
    StaticFloor,
}

/// Outcome of the taint rules for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintVerdict {
    /// No taint rule applies.
    Pass,
    /// A person must approve; the rules that hold it.
    RequireApproval(Vec<TaintRule>),
}

fn is_state_changing(call: &CallFacts) -> bool {
    call.effect != Effect::ReadOnly || call.classes.contains(&ActionClass::CodeExecution)
}

/// Applies the exfiltration and mutation rules to one call.
#[must_use]
pub fn evaluate(taint: &Taint, call: &CallFacts) -> TaintVerdict {
    let mut rules = Vec::new();
    let sink = call.classes.contains(&ActionClass::ExternalSink);

    if taint.untrusted_content && taint.sensitive_data && sink {
        rules.push(TaintRule::Exfiltration);
    }
    if taint.untrusted_content && is_state_changing(call) {
        let exempt = call.effect == Effect::Additive
            && call.internal_record
            && call.classes.is_empty()
            && call.record_in_task_scope
            && call.autonomy >= Autonomy::L3;
        if !exempt {
            rules.push(TaintRule::Mutation);
        }
    }
    if rules.is_empty() {
        TaintVerdict::Pass
    } else {
        TaintVerdict::RequireApproval(rules)
    }
}

/// What the Registry says about an agent's reachable tools, for the static
/// taint floor (Release 1a, before live taint exists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentReach {
    /// Some reachable tool returns Z3 content (or has no valid zone grant).
    pub untrusted_source: bool,
    /// Some reachable tool is labelled a sensitive source.
    pub sensitive_source: bool,
    /// Some reachable tool is an external sink.
    pub external_sink: bool,
}

/// Static floor: an agent whose tools combine all three needs approval on
/// sinks. Live flags waive it while the tree has no Z3 intake.
#[must_use]
pub fn static_floor(reach: AgentReach, call: &CallFacts, live: Option<&Taint>) -> TaintVerdict {
    let lethal = reach.untrusted_source && reach.sensitive_source && reach.external_sink;
    let sink = call.classes.contains(&ActionClass::ExternalSink);
    let waived = live.is_some_and(|t| !t.untrusted_content);
    if lethal && sink && !waived {
        TaintVerdict::RequireApproval(vec![TaintRule::StaticFloor])
    } else {
        TaintVerdict::Pass
    }
}

/// Default read lease beyond the call deadline (deadline + 5 s).
pub const LEASE_MARGIN_MS: u64 = 5_000;
/// A sink decision waits at most this long for open leases.
pub const SINK_WAIT_MS: u64 = 2_000;

/// Open read leases of one tree. A call to a Z3 source opens a lease when it
/// is *sent*; gate 8 writes the taint flag and then closes the lease before
/// the content is released. A sink decision that finds open leases waits up
/// to two seconds, then decides as if the tree were tainted.
#[derive(Debug, Clone, Default)]
pub struct ReadLeases {
    leases: Vec<(String, u64)>,
}

/// What a sink decision should do about open leases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseView {
    /// No open lease: decide on the recorded taint.
    Settled,
    /// Leases are open and the wait budget remains: wait and re-check.
    Wait,
    /// Leases still open after the wait budget: decide as untrusted content.
    AssumeTainted,
}

impl ReadLeases {
    /// No leases.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a lease for a call sent at `now_ms` with `deadline_ms`.
    pub fn open(&mut self, call_id: &str, deadline_ms: u64) {
        self.leases.push((
            call_id.to_owned(),
            deadline_ms.saturating_add(LEASE_MARGIN_MS),
        ));
    }

    /// Closes a lease after gate 8 wrote the flag.
    pub fn close(&mut self, call_id: &str) {
        self.leases.retain(|(id, _)| id != call_id);
    }

    /// View for a sink decision at `now_ms` that has already waited `waited_ms`.
    /// An expired lease still counts as open: the flag may not have been
    /// written, so the tree is treated as tainted rather than clean.
    #[must_use]
    pub fn sink_view(&self, now_ms: u64, waited_ms: u64) -> LeaseView {
        if self.leases.is_empty() {
            return LeaseView::Settled;
        }
        let any_expired = self.leases.iter().any(|(_, until)| now_ms > *until);
        if any_expired || waited_ms >= SINK_WAIT_MS {
            LeaseView::AssumeTainted
        } else {
            LeaseView::Wait
        }
    }
}
