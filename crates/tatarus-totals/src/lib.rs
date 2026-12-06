//! Running totals and budget counters for high-impact limits.
//!
//! TatarusGate enforces several rate and budget limits on the request path:
//!
//! - Calls per delegation tree ([`CALLS_PER_TREE`](tatarus_core::limits::delegation::CALLS_PER_TREE))
//! - Pending approvals per tree ([`PENDING_PER_TREE`](tatarus_core::limits::approval::PENDING_PER_TREE))
//! - Delegations per hour per root
//! - Tokens per second per caller
//! - Roots per user per hour
//!
//! This crate holds the counter logic. It has no I/O: a production
//! deployment wraps [`TotalsStore`] with persistence that meets the 10 ms
//! counter-store deadline
//! ([`COUNTER_STORE`](tatarus_core::limits::deadline::COUNTER_STORE)).

pub mod counter;
pub mod error;
pub mod identity;
pub mod store;
pub mod tree;
pub mod window;

pub use counter::{BudgetCounter, CounterSnapshot, Gauge};
pub use error::TotalsError;
pub use identity::{IdentityBudget, IdentityClass, IdentityClassConfig, IdentitySnapshot};
pub use store::{TotalsStore, TreeConfig};
pub use tree::{TreeBudget, TreeSnapshot};
pub use window::{RateWindow, WindowSnapshot};
