//! Discovery scanner domain types for Nexus TatarusGate.
//!
//! The discovery scanner finds traffic that bypasses enforcement points.
//! It compares what it observes against the Registry's Capability Cards
//! and responds according to the response table: automatic holds for
//! unapproved workloads inside the mesh, alerts for those outside it.
//!
//! Automation has a budget: at most 3 automatic holds in 10 minutes and
//! 5% of backends in one hour. A hold expires after 1 hour unless a
//! human confirms it. Platform identities are exempt. Every new rule
//! starts in dry-run.

mod budget;
mod finding;
mod hold;
mod response;

pub use budget::{
    AutomationBudget, BudgetDeny, BACKEND_WINDOW_MS, HOLD_EXPIRY_MS, HOLD_WINDOW_MS,
    MAX_BACKEND_PERCENT_PER_HOUR, MAX_HOLDS_PER_10_MIN,
};
pub use finding::{Boundary, Confidence, Finding, Surface};
pub use hold::{Hold, HoldState};
pub use response::{classify_response, Response};
