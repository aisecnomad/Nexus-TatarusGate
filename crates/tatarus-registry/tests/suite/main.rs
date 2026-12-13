//! Integration tests of `tatarus-registry`. One binary, so that the crate and its
//! dependencies are linked once.
//!
//! The modules are declared under `cfg(test)` so that the test-only allowance of
//! `unwrap` in `clippy.toml` covers their helper functions as well as the tests.

#[cfg(test)]
mod assurance;
#[cfg(test)]
mod common;
#[cfg(test)]
mod contract_replay;
#[cfg(test)]
mod defaults;
#[cfg(test)]
mod drift;
#[cfg(test)]
mod gateway_agreement;
#[cfg(test)]
mod lint;
#[cfg(test)]
mod load;
#[cfg(test)]
mod pin_vectors;
#[cfg(test)]
mod properties;
#[cfg(test)]
mod resource;
#[cfg(test)]
mod validation;
#[cfg(test)]
mod workflow;
