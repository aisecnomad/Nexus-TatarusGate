//! Performance benchmarking rig for Nexus TatarusGate.
//!
//! Measures enforcement-pipeline latency percentiles (p50 / p95 / p99 / max),
//! throughput, and comparison against a baseline threshold.  The "15 % fork
//! performance exit gate" in the Phase 0 release gates requires that the
//! TatarusGate fork's p99 latency stays within 115 % of the upstream baseline.

mod error;
mod histogram;
mod report;
mod runner;
mod throughput;

pub use error::BenchError;
pub use histogram::LatencyHistogram;
pub use report::BenchReport;
pub use runner::{BenchRunner, BenchScenario};
pub use throughput::ThroughputCounter;
