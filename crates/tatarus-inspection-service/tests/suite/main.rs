//! Tests of the Engine's side of the fast-path service: the deadline, the
//! circuit breaker, what a miss does to a call, the request and reply
//! contract, and the sample of low-risk traffic with its measurement.
//!
//! The contract tests feed the real fast-path scanner of `tatarus-inspection`
//! rather than a stand-in, so a result the scanner can produce is a result the
//! contract is shown to carry.
//!
//! Every module is marked `#[cfg(test)]` so that the workspace's allowance of
//! `unwrap` and indexing in tests (`clippy.toml`) covers the helpers as well
//! as the test functions, as it does in the other crates' test suites.

#[cfg(test)]
mod breaker;
#[cfg(test)]
mod client;
#[cfg(test)]
mod common;
#[cfg(test)]
mod contract;
#[cfg(test)]
mod deadline;
#[cfg(test)]
mod measure;
#[cfg(test)]
mod miss;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod sample;
#[cfg(test)]
mod scenario;
