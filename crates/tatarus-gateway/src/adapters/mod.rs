//! Adapters from the gateway's [ports](crate::ports) to the platform's
//! crates. The binary wires these; tests may wire scripted backends in
//! their place.

pub mod caller;
pub mod engine;
pub mod registry;
pub mod revocation;
pub mod token;
pub mod tree;
pub mod wal;
