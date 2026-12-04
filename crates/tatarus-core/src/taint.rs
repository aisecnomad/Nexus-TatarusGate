//! Taint: what a delegation tree has been exposed to.
//!
//! Taint is live state kept per delegation tree. It is looked up when a
//! decision is made and is never frozen into a token. Two properties are built
//! into the types:
//!
//! - **Taint only rises.** [`TaintFlags`] has a join and no way to clear a
//!   flag. Only the Token Service can open a tree as clean, and nothing can
//!   make a tainted tree clean again.
//! - **Missing means tainted.** A taint record that is absent, unsigned or
//!   older than the tree's watermark is read through [`TaintView::Unknown`],
//!   whose effective value has every flag set.

use serde::{Deserialize, Serialize};

/// The taint flags of a delegation tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct TaintFlags {
    /// The tree has taken in content that nobody trusted to instruct it:
    /// Zone 3 content such as a web page, an inbound e-mail or the output of
    /// an unreviewed tool.
    pub untrusted_content: bool,
    /// The tree has taken in data that must not leave: personal data, secrets
    /// or the output of a source the Registry labels sensitive.
    pub sensitive_data: bool,
}

impl TaintFlags {
    /// A tree that has taken in nothing yet. Only the Token Service may open a
    /// tree in this state.
    pub const CLEAN: Self = Self {
        untrusted_content: false,
        sensitive_data: false,
    };

    /// Every flag set: the reading of a record that cannot be trusted.
    pub const ALL: Self = Self {
        untrusted_content: true,
        sensitive_data: true,
    };

    /// The least upper bound of two flag sets. Flags are only ever added.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            untrusted_content: self.untrusted_content || other.untrusted_content,
            sensitive_data: self.sensitive_data || other.sensitive_data,
        }
    }

    /// Whether any flag is set.
    #[must_use]
    pub const fn is_tainted(self) -> bool {
        self.untrusted_content || self.sensitive_data
    }

    /// Whether the tree holds both untrusted content and sensitive data: the
    /// state in which sending anything to an external sink needs approval.
    #[must_use]
    pub const fn is_exfiltration_risk(self) -> bool {
        self.untrusted_content && self.sensitive_data
    }

    /// Whether every flag set in `self` is also set in `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (!self.untrusted_content || other.untrusted_content)
            && (!self.sensitive_data || other.sensitive_data)
    }
}

/// What a reader knows about a tree's taint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaintView {
    /// An authentic, current record was read.
    Known(TaintFlags),
    /// No record, an unsigned record, a record that failed verification or
    /// one older than the tree's watermark.
    Unknown,
}

impl TaintView {
    /// The flags a decision must use. An unknown view is fully tainted.
    #[must_use]
    pub const fn effective(self) -> TaintFlags {
        match self {
            Self::Known(flags) => flags,
            Self::Unknown => TaintFlags::ALL,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STATES: [TaintFlags; 4] = [
        TaintFlags {
            untrusted_content: false,
            sensitive_data: false,
        },
        TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        },
        TaintFlags {
            untrusted_content: false,
            sensitive_data: true,
        },
        TaintFlags {
            untrusted_content: true,
            sensitive_data: true,
        },
    ];

    #[test]
    fn join_never_clears_a_flag() {
        for a in ALL_STATES {
            for b in ALL_STATES {
                let joined = a.join(b);
                assert!(a.is_subset_of(joined) && b.is_subset_of(joined));
                assert_eq!(joined, b.join(a), "join is commutative");
                assert_eq!(joined.join(a), joined, "join is idempotent");
            }
        }
    }

    #[test]
    fn a_missing_record_is_fully_tainted() {
        assert_eq!(TaintView::Unknown.effective(), TaintFlags::ALL);
        assert!(TaintView::Unknown.effective().is_exfiltration_risk());
        assert_eq!(
            TaintView::Known(TaintFlags::CLEAN).effective(),
            TaintFlags::CLEAN
        );
    }

    #[test]
    fn exfiltration_risk_needs_both_flags() {
        let risky: Vec<bool> = ALL_STATES
            .iter()
            .map(|f| f.is_exfiltration_risk())
            .collect();
        assert_eq!(risky, [false, false, false, true]);
    }
}
