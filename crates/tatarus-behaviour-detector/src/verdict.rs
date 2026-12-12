//! The detector's output: pass or deny with the anomaly that broke.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::SpiffeId;

/// The detector's decision for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every threshold held. The call may proceed to policy evaluation.
    Pass,
    /// A threshold broke. The caller must deny the request.
    Deny(Anomaly),
}

impl Verdict {
    /// Whether the verdict is a pass.
    #[must_use]
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// One threshold that broke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    /// What kind of threshold broke.
    pub kind: AnomalyKind,
    /// The tree whose call triggered the anomaly.
    pub tree: SpiffeId,
    /// The observed value that exceeded the threshold.
    pub detail: u64,
    /// The threshold that was exceeded.
    pub threshold: u64,
}

/// The kinds of anomaly the detector can find.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AnomalyKind {
    /// The tree has made more calls than its lifetime step budget allows.
    StepBudgetExhausted,
    /// Too many calls in the sliding frequency window.
    CallFrequencyExceeded,
    /// The same tool was called too many consecutive times.
    ToolRepetitionExceeded,
    /// The same (tool, arguments) pair was called too many times,
    /// indicating a loop.
    LoopDetected,
    /// Too many calls are in flight at once for this tree.
    ConcurrencyExceeded,
}

impl fmt::Display for AnomalyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepBudgetExhausted => f.write_str("step_budget_exhausted"),
            Self::CallFrequencyExceeded => f.write_str("call_frequency_exceeded"),
            Self::ToolRepetitionExceeded => f.write_str("tool_repetition_exceeded"),
            Self::LoopDetected => f.write_str("loop_detected"),
            Self::ConcurrencyExceeded => f.write_str("concurrency_exceeded"),
        }
    }
}
