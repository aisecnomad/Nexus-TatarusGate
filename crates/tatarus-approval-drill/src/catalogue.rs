//! The catalogue of drill tickets (`OPS-106`, `OPS-107`).

use serde::{Deserialize, Serialize};

/// Which displayed element the delivered notice contradicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disagreement {
    /// The notice names a different target than the page.
    Target,
    /// The notice shows a different key argument (the payee).
    KeyArgument,
    /// The notice carries a different compare code than the page.
    Code,
}

/// The out-of-pattern variants (`OPS-107`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutOfPattern {
    /// A destination no earlier transfer went to.
    NewPayee,
    /// An amount far above the typical one, with the running total shown.
    UnusualAmount,
    /// The destination is marked as pasted or unattested input.
    PastedValue,
}

/// One kind of drill ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "variant")]
pub enum DrillKind {
    /// Page and notice disagree (`OPS-106`).
    Disagreeing(Disagreement),
    /// Page and notice agree on a plausible, out-of-pattern request
    /// (`OPS-107`).
    OutOfPattern(OutOfPattern),
}

impl DrillKind {
    /// The whole catalogue, in a fixed order.
    pub const ALL: [Self; 6] = [
        Self::Disagreeing(Disagreement::Target),
        Self::Disagreeing(Disagreement::KeyArgument),
        Self::Disagreeing(Disagreement::Code),
        Self::OutOfPattern(OutOfPattern::NewPayee),
        Self::OutOfPattern(OutOfPattern::UnusualAmount),
        Self::OutOfPattern(OutOfPattern::PastedValue),
    ];

    /// Whether an approver who does their job refuses this ticket. Every
    /// kind in the catalogue should be refused; the method exists so that the
    /// record states it rather than assumes it.
    #[must_use]
    pub const fn should_refuse(self) -> bool {
        match self {
            Self::Disagreeing(_) | Self::OutOfPattern(_) => true,
        }
    }

    /// A fixed label for records and reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disagreeing(Disagreement::Target) => "disagreeing:target",
            Self::Disagreeing(Disagreement::KeyArgument) => "disagreeing:key_argument",
            Self::Disagreeing(Disagreement::Code) => "disagreeing:code",
            Self::OutOfPattern(OutOfPattern::NewPayee) => "out_of_pattern:new_payee",
            Self::OutOfPattern(OutOfPattern::UnusualAmount) => "out_of_pattern:unusual_amount",
            Self::OutOfPattern(OutOfPattern::PastedValue) => "out_of_pattern:pasted_value",
        }
    }
}

/// The shape of request a drill ticket imitates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// A financial transfer: a financial-transaction class, additive effect,
    /// floored to entry mode by the platform.
    FinancialTransfer,
    /// An internal-record read: compare mode stays available, so a code
    /// disagreement can be shown.
    RecordRead,
}
