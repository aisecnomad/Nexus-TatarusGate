//! Cross-cluster revocation propagation and partition mode for Nexus TatarusGate.
//!
//! The per-cluster revocation system in `tatarus-revocation-state` handles
//! signed kill journals and freshness heartbeats within one cluster. This
//! crate sits above it: when a kill is committed in any cluster, the global
//! tier propagates it to every other cluster within the cross-cluster target
//! (5 seconds).
//!
//! # Partition mode
//!
//! When a cluster cannot reach the global tier, it enters partition mode.
//! Partition mode preserves safety by restricting what partitioned clusters
//! may do: they cannot create new delegations, and high-impact actions
//! are refused. A cluster that reconnects replays any kills it missed.
//!
//! # Design rules
//!
//! * **No I/O.** The crate is pure logic. Network transport, storage and
//!   clocks are provided by callers. Time comes from arguments.
//! * **Fail closed.** A cluster whose global state is unknown is treated as
//!   partitioned: it may still serve reads on live trees, but nothing more.
//! * **Kills are monotonic.** A kill that reaches the global tier is never
//!   retracted. A cluster that missed a kill catches up; it never learns
//!   that a kill was undone.
//! * **Idempotent propagation.** Delivering the same kill twice to a cluster
//!   is harmless: the second delivery is a no-op.

mod cluster;
mod error;
mod partition;
mod propagation;
mod tier;

pub use cluster::{ClusterId, ClusterState, ClusterStatus};
pub use error::GlobalRevocationError;
pub use partition::{PartitionMode, PartitionPolicy};
pub use propagation::{PropagationEntry, PropagationOutcome, PropagationRecord};
pub use tier::{GlobalRevocationTier, GlobalView, KillOrigin};
