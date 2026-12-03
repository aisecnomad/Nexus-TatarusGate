//! Integration tests of `tatarus-registry`. One binary, so that the crate and its
//! dependencies are linked once.
//!
//! The modules are declared under `cfg(test)` so that the test-only allowance of
//! `unwrap` in `clippy.toml` covers their helper functions as well as the tests.

#[cfg(test)]
mod common;
#[cfg(test)]
mod load;
#[cfg(test)]
mod pin_vectors;
#[cfg(test)]
mod validation;
