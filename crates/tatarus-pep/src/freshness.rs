//! The degradation ladder: what a node still does as its revocation copy
//! goes stale.
//!
//! A node that cannot hear the Revocation service does not know what has been
//! killed. It gives up capability in steps, most dangerous first. Every
//! refusal on the ladder is an outage to the caller, never a denial.

use std::time::Duration;

use tatarus_core::Effect;
use tatarus_core::limits::freshness as limits;

use crate::call::{Target, TargetKind};

/// How stale a node's revocation copy is, as a state on the ladder.
///
/// The states are ordered from the one that runs the most to the one that
/// runs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Freshness {
    /// Within half the budget. Everything runs.
    Fresh,
    /// Past half the budget. Everything runs and an alert fires.
    Warning,
    /// Past the budget. High-impact calls, destructive writes, new
    /// delegations and new trees are refused.
    Restricted,
    /// Still partitioned after the paging threshold. Same limits as
    /// [`Freshness::Restricted`].
    SustainedPartition,
    /// Every write and every new tree is refused.
    Contained,
    /// The node has never verified a heartbeat, so it holds no revocation
    /// list it can trust. Nothing runs.
    Unverified,
}

impl Freshness {
    /// The state of a gateway or of a boundary sidecar on the push stream.
    ///
    /// `staleness` is the time since the last good heartbeat, measured on the
    /// node's monotonic clock. `None` means the node has never had a good
    /// heartbeat.
    #[must_use]
    pub fn at_gateway(staleness: Option<Duration>) -> Self {
        let Some(staleness) = staleness else {
            return Self::Unverified;
        };
        if staleness >= limits::GATEWAY_CONTAINED {
            Self::Contained
        } else if staleness >= limits::GATEWAY_SUSTAINED_PARTITION {
            Self::SustainedPartition
        } else if staleness >= limits::GATEWAY_RESTRICTED {
            Self::Restricted
        } else if staleness >= limits::GATEWAY_WARNING {
            Self::Warning
        } else {
            Self::Fresh
        }
    }

    /// Whether a call to `target` still runs in this state.
    ///
    /// `tree_live` says whether the call belongs to a delegation tree this
    /// node already knew when its copy was last current: the call carries a
    /// verified token, and the tree began before the copy's last heartbeat.
    ///
    /// The specification's table lists what still runs, and this function
    /// permits exactly that list, read the narrower way wherever the wording
    /// allows two readings:
    ///
    /// - "On trees that are already live" limits every entry of the
    ///   restricted row, not only the additive writes. A stale node cannot
    ///   tell whether the user or the workload behind a new tree has been
    ///   killed, so it starts none.
    /// - A read-only call on a high-impact tool counts as a high-impact call.
    /// - A destructive write to an internal record is not an "additive
    ///   internal write".
    /// - A model route keeps to the effect limits of its row. The table
    ///   lists "model routes" among what runs, and its refusal column for
    ///   the contained row says "every write". A model route whose recorded
    ///   effect is destructive is refused past the budget, and one that
    ///   writes at all is refused once contained. No ballot of ledger round
    ///   6 (V17) kept the earlier reading, in which a model route ran
    ///   whatever its effect.
    ///
    /// One reading is still open. A model route in a high-impact class runs
    /// here, because [`Target::is_high_impact`] excepts model routes. Round
    /// 6 split evenly on whether it should, and the question is with the
    /// maintainer.
    #[must_use]
    pub fn permits(self, target: &Target, tree_live: bool) -> bool {
        match self {
            Self::Fresh | Self::Warning => true,
            Self::Restricted | Self::SustainedPartition => {
                let effect_runs = match target.effect {
                    Effect::ReadOnly | Effect::Additive => true,
                    Effect::Destructive => false,
                };
                tree_live
                    && effect_runs
                    && match target.kind {
                        TargetKind::Model => true,
                        TargetKind::Agent => false,
                        TargetKind::Tool => !target.is_high_impact(),
                    }
            }
            Self::Contained => {
                let effect_runs = match target.effect {
                    Effect::ReadOnly => true,
                    Effect::Additive | Effect::Destructive => false,
                };
                tree_live
                    && effect_runs
                    && match target.kind {
                        TargetKind::Model => true,
                        TargetKind::Agent => false,
                        TargetKind::Tool => !target.is_high_impact(),
                    }
            }
            Self::Unverified => false,
        }
    }
}
