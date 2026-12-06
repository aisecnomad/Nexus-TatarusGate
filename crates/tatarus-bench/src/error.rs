//! Benchmark errors.

use std::fmt;

/// Errors that can occur during benchmarking.
#[derive(Debug)]
pub enum BenchError {
    /// No samples were recorded.
    NoSamples,
    /// The scenario configuration is invalid.
    InvalidScenario(&'static str),
}

impl fmt::Display for BenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSamples => f.write_str("no latency samples recorded"),
            Self::InvalidScenario(msg) => write!(f, "invalid scenario: {msg}"),
        }
    }
}

impl std::error::Error for BenchError {}
