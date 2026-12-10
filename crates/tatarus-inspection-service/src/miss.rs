//! What a miss does to a call (`DEP-134`, `DEP-135`, `DEP-136`).
//!
//! A *miss* is a fast-path check that did not come back with a valid answer
//! in time: the service is down, it answered late, the reply failed
//! validation, or the breaker is open and the call was never sent. Every
//! cause is treated alike, because a caller that has no verdict cannot tell
//! them apart and must not guess.
//!
//! [`decide_miss`] applies the rules in this order, and the first that
//! matches decides:
//!
//! 1. **The call is in one of six classes** (`DEP-134`): a high-impact
//!    action, external egress, a model route, a memory write, a call to a
//!    destination of trust tier 2 or 3, or a call on an MNPI-governed route.
//!    The call is refused, whatever the route sets. A route that sets
//!    `pass_tainted` does not change this.
//! 2. **The route does not set `inspection.fastPathOnMiss`** (`DEP-135`). The
//!    call is refused. Only `pass_tainted` is specified, and the specification
//!    gives no default (`DEP-Q17`), so *unset* is read as the stricter of the
//!    two possible readings.
//! 3. **The tree is not known to be clean.** The route says `pass_tainted`,
//!    but the specification describes that case only for a tree "not yet
//!    tainted" and is silent about the rest (`DEP-Q17`). This crate refuses.
//!    Passing content nobody inspected into a tree that already holds
//!    untrusted content or sensitive data is the combination the taint flags
//!    exist to stop, and the library's rule for content that cannot be
//!    converted (`tatarus_inspection::evaluate_modality_policy`) blocks on a
//!    tainted path in the same way. A tree whose taint is assumed or unknown
//!    is not known to be clean.
//! 4. **Otherwise the content passes uninspected** (`DEP-136`) and the tree
//!    takes both `untrusted_content` and `sensitive_data`. The receipt must
//!    say that the content was not inspected. Nothing in this crate writes
//!    the receipt or the taint record: the caller does, from the outcome.
//!
//! The answer to a refusal is [`MissOutcome::refusal`]: the core
//! `DependencyUnavailable` reason, which is a 503 that carries `Retry-After`,
//! at the gate that asked.
//!
//! # What this does not decide
//!
//! In the response direction the call has usually run already. A 503 that
//! invites a retry of a call that changed state is the pipeline's to handle
//! with its operation identifiers. The specification gives one behaviour for
//! both directions and this module follows it.

use std::collections::BTreeSet;
use std::fmt;

use tatarus_core::{Reason, Refusal, Stage, TaintFlags, TaintView, TrustTier};

use crate::deadline::Direction;

/// The value of `inspection.fastPathOnMiss` that lets a call through.
pub const PASS_TAINTED: &str = "pass_tainted";

/// The name of the route setting.
pub const SETTING_NAME: &str = "inspection.fastPathOnMiss";

/// One of the six classes of call that a miss always refuses (`DEP-134`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MissClass {
    /// A call whose tool is in a high-impact action class.
    HighImpact,
    /// A call that sends content out of the deployment.
    ExternalEgress,
    /// A call on a model route.
    ModelRoute,
    /// A write to the memory store.
    MemoryWrite,
    /// A call to a destination of trust tier 2 (partner) or 3 (untrusted).
    PartnerOrUntrustedDestination,
    /// A call on an MNPI-governed route.
    MnpiGoverned,
}

impl MissClass {
    /// Every class, in the order of the specification.
    pub const ALL: [Self; 6] = [
        Self::HighImpact,
        Self::ExternalEgress,
        Self::ModelRoute,
        Self::MemoryWrite,
        Self::PartnerOrUntrustedDestination,
        Self::MnpiGoverned,
    ];

    /// The name used in receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HighImpact => "high_impact",
            Self::ExternalEgress => "external_egress",
            Self::ModelRoute => "model_route",
            Self::MemoryWrite => "memory_write",
            Self::PartnerOrUntrustedDestination => "partner_or_untrusted_destination",
            Self::MnpiGoverned => "mnpi_governed",
        }
    }
}

impl fmt::Display for MissClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the Engine knows about a call when the fast path misses.
///
/// There is no `Default` and no `..` shorthand to lean on: the struct is
/// filled in field by field, so a field added later for a new class is a
/// compile error at every place that builds one, never a silent `false`.
///
/// Each fact comes from signed configuration (the Registry and the route),
/// never from the call or from the model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFacts {
    /// Whether the tool is in a high-impact action class. Take it from
    /// `ActionClasses::is_high_impact`: its reading of "not recorded" is
    /// every high-impact class.
    pub high_impact: bool,
    /// Whether the call sends content out of the deployment.
    pub external_egress: bool,
    /// Whether the route is a model route.
    pub model_route: bool,
    /// Whether the call writes to the memory store.
    pub memory_write: bool,
    /// The trust tier of the destination. `None` means the Registry records
    /// none, which is read as untrusted.
    pub destination_tier: Option<TrustTier>,
    /// Whether the route is governed for material non-public information.
    pub mnpi_governed: bool,
}

impl CallFacts {
    /// The classes of `DEP-134` this call is in. Empty for any other call.
    #[must_use]
    pub fn strict_classes(&self) -> BTreeSet<MissClass> {
        let mut classes = BTreeSet::new();
        if self.high_impact {
            classes.insert(MissClass::HighImpact);
        }
        if self.external_egress {
            classes.insert(MissClass::ExternalEgress);
        }
        if self.model_route {
            classes.insert(MissClass::ModelRoute);
        }
        if self.memory_write {
            classes.insert(MissClass::MemoryWrite);
        }
        if !TrustTier::from_recorded(self.destination_tier).is_internal() {
            classes.insert(MissClass::PartnerOrUntrustedDestination);
        }
        if self.mnpi_governed {
            classes.insert(MissClass::MnpiGoverned);
        }
        classes
    }
}

/// The value of `inspection.fastPathOnMiss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FastPathOnMiss {
    /// Let the call through uninspected on a clean tree and taint the tree.
    PassTainted,
}

/// A value of `inspection.fastPathOnMiss` that is not `pass_tainted`.
///
/// Only one value is specified (`DEP-Q17`). A route that names another is a
/// configuration error to be refused when the bundle loads, never a value to
/// be guessed at: guessing "pass" would open a route, and guessing "refuse"
/// would hide the typo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("inspection.fastPathOnMiss must be unset or `pass_tainted`")]
pub struct UnknownSetting;

impl FastPathOnMiss {
    /// Reads the route setting: `None` for unset, `Some(text)` for a value.
    ///
    /// The text must be exactly `pass_tainted`: no trimming and no case
    /// folding, so a configuration that is not exactly what was reviewed is
    /// not accepted.
    ///
    /// # Errors
    /// [`UnknownSetting`] for any other text, the empty string included.
    pub fn from_setting(setting: Option<&str>) -> Result<Option<Self>, UnknownSetting> {
        match setting {
            None => Ok(None),
            Some(PASS_TAINTED) => Ok(Some(Self::PassTainted)),
            Some(_) => Err(UnknownSetting),
        }
    }
}

/// Why a miss refuses the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefuseWhy {
    /// The call is in at least one of the six classes (`DEP-134`). The set is
    /// never empty.
    Class(BTreeSet<MissClass>),
    /// The route does not set `inspection.fastPathOnMiss` (`DEP-135`).
    RouteDoesNotPass,
    /// The route passes on a miss, but the tree is not known to be clean
    /// (`DEP-Q17`).
    TreeNotClean,
}

/// What to do with a call whose fast-path check missed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MissOutcome {
    /// Refuse the call. No content reaches a model, a tool or a memory store.
    Refuse(RefuseWhy),
    /// Let the content through uninspected. Raise [`MissOutcome::taint_delta`]
    /// on the tree and record in the receipt that the content was not
    /// inspected.
    PassUninspected,
}

impl MissOutcome {
    /// The taint to join into the tree: both flags for a pass (`DEP-136`),
    /// none for a refusal, which let nothing in.
    #[must_use]
    pub const fn taint_delta(&self) -> TaintFlags {
        match self {
            Self::Refuse(_) => TaintFlags::CLEAN,
            Self::PassUninspected => TaintFlags::ALL,
        }
    }

    /// Whether the call is refused.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::Refuse(_))
    }

    /// The answer for the caller, for a refusal: the core
    /// `DependencyUnavailable` reason, a 503 with `Retry-After`, at the gate
    /// that asked. `None` for a pass.
    ///
    /// Like every `Refusal`, it carries no detail. [`RefuseWhy`] belongs in
    /// the receipt.
    #[must_use]
    pub fn refusal(&self, direction: Direction) -> Option<Refusal> {
        match self {
            Self::Refuse(_) => Some(Refusal::new(
                Reason::DependencyUnavailable,
                match direction {
                    Direction::Request => Stage::InspectRequest,
                    Direction::Response => Stage::InspectAndRecord,
                },
            )),
            Self::PassUninspected => None,
        }
    }
}

/// Decides what a miss does to a call.
///
/// `setting` is the route's `inspection.fastPathOnMiss`, already read with
/// [`FastPathOnMiss::from_setting`]. `tree` is the delegation tree's taint as
/// the state store gave it, unchanged: an assumed or unknown view is not
/// known to be clean.
#[must_use]
pub fn decide_miss(
    facts: &CallFacts,
    setting: Option<FastPathOnMiss>,
    tree: TaintView,
) -> MissOutcome {
    let classes = facts.strict_classes();
    if !classes.is_empty() {
        return MissOutcome::Refuse(RefuseWhy::Class(classes));
    }
    match setting {
        None => MissOutcome::Refuse(RefuseWhy::RouteDoesNotPass),
        Some(FastPathOnMiss::PassTainted) => {
            if tree == TaintView::Known(TaintFlags::CLEAN) {
                MissOutcome::PassUninspected
            } else {
                MissOutcome::Refuse(RefuseWhy::TreeNotClean)
            }
        }
    }
}
