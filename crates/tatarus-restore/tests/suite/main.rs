//! Tests of the restore check: rebuilding running totals from verified
//! records, the plan that compares them with a restored store, and the gate.
//!
//! Every record is signed by a node under a pinned root, read back through the
//! path the Receipt WAL's reader uses, and sorted under the reader's grants,
//! so a record that reaches the code under test is one a reader would have
//! passed on.
//!
//! Every module is marked `#[cfg(test)]` so that the workspace's allowance of
//! `unwrap` and indexing in tests (`clippy.toml`) covers the helpers as well
//! as the test functions, as it does in the other crates' test suites.

#[cfg(test)]
mod common;
#[cfg(test)]
mod gate;
#[cfg(test)]
mod plan;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod rebuild;
#[cfg(test)]
mod scenario;
