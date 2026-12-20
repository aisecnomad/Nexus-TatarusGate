//! Approver drills for Nexus TatarusGate.
//!
//! Human approval is a control performed by people, and its quality is
//! measured like any other control (`OPS-104`). The attack loop issues
//! synthetic approval tickets into the real queues approvers work from
//! (`OPS-105`); this crate mints those tickets, labels them, decides which
//! notice an approver is shown, and turns the decisions into per-group
//! figures. It performs no delivery and no I/O: the attack loop calls
//! [`mint`], submits the [`TicketIntake`] to the Approval Verifier's desk as
//! any intake caller would, chooses the batch with [`prepare_drill_notices`]
//! before delivery, records each decision as a [`DrillOutcome`], and runs [`report`].
//!
//! # The two kinds of drill ticket
//!
//! - [`DrillKind::Disagreeing`] (`OPS-106`): the signing page and the
//!   independent notice show different requests. The desk renders the page
//!   from the ticket; the drill delivers a notice that differs in one
//!   displayed field or in the code ([`Disagreement`]). An approver who
//!   compares them should refuse.
//! - [`DrillKind::OutOfPattern`] (`OPS-107`): page and notice agree, and the
//!   request is plausible but out of pattern: a new payee, an unusual amount,
//!   or a value marked as pasted ([`OutOfPattern`]).
//!
//! Every ticket in the catalogue is one an approver should refuse, and its
//! [`DrillRecord`] says so.
//!
//! # Void by construction
//!
//! A drill ticket is minted only for a registered test identity and only
//! against a registered sink backend ([`DrillRegistry`], `OPS-114`); an
//! attempt to mint one for anything else is refused. Before running drills
//! the deployment must block release and dispatch for these tickets
//! (`OPS-115`). The crate supplies [`DrillRegistry::redemption_verdict`].
//! The Token Service and Engine do not yet apply [`Redemption::VoidDrill`].
//!
//! # Accounting
//!
//! The false-accept rate of a group is the share of its drill tickets that
//! should have been refused and were approved (`OPS-108`), computed per group
//! and never per person: a [`DrillOutcome`] has no field for who decided, so
//! a ranking of individuals cannot be built from this crate's data
//! (`OPS-113`). Every rate carries its sample size and a 95% confidence
//! interval (`DEP-289`), the median time from arrival to decision stands
//! beside it (`OPS-109`), and a group above the threshold has entry mode
//! required for every approval ([`code_mode_for_group`], `OPS-110`). The
//! threshold is 5% and marked proposed until the first quarter of drill
//! data sets it (`OPS-112`).
//!
//! # What this crate does not do
//!
//! It does not schedule drills, deliver notices, talk to the desk or store
//! anything. The desk does not yet consult [`GroupPosture`] at intake, so the
//! entry-mode escalation is a floor that whichever component submits an intake
//! has to apply when it builds the next one for that group. An attack loop can
//! do that for its own drill tickets only, and nothing in this repository
//! calls this crate yet.
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod catalogue;
mod error;
mod mint;
mod registry;
mod report;

pub use catalogue::{Disagreement, DrillKind, OutOfPattern, Profile};
pub use error::{DrillError, MAX_NAME_BYTES};
pub use mint::{
    DrillRecord, DrillSpec, DrillTicket, KNOWN_PAYEE, NoticeDelivery, Randomness,
    TYPICAL_AMOUNT_MINOR, UNUSUAL_AMOUNT_MINOR, mint, notice_to_deliver, prepare_drill_notices,
};
pub use registry::{DrillRegistry, Redemption, SinkBackend, SinkTool, VoidReason};
pub use report::{
    Decision, DrillOutcome, DrillReport, GroupPosture, GroupReport, KindFigure, Rate, Threshold,
    ThresholdStatus, code_mode_for_group, report, wilson_95,
};
pub use tatarus_approval_verifier::wire::{CodeModeWire, IntakeReceipt, NoticeWire, TicketIntake};
