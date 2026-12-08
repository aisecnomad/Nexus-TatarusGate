//! Node-signed security state, authenticated time, and compromised node-key
//! revocation & re-signing (`RMP-039`, `RMP-040`, `RMP-046`).
//!
//! - [`state`]: per-node certified Ed25519 signing and verification of
//!   delegation-tree security state (`RMP-039`), with strict `(node_id, pod_uid)`
//!   attribution and key-revocation enforcement.
//! - [`time`]: authenticated time validation (`RFC 8915 NTS` / signed freshness
//!   statements under `RootKeyClass::Freshness`) bound directly to the
//!   [`tatarus_revocation::Freshness`] step-down ladder (`RMP-040`).
//! - [`compromise`]: end-to-end compromised node-key revocation, rejection of
//!   pre-revocation state, active-tree re-signing under a fresh certified node
//!   key, and monotonic duration reporting (`RMP-046`).

pub mod compromise;
pub mod state;
pub mod time;

pub use compromise::{
    AuthoritativeCompromiseContext, AuthoritativeTreeRecord, ResignDrillReport,
    execute_compromise_resign_drill, execute_compromise_resign_from_authority,
    execute_compromise_resign_from_authority_with_epoch,
    execute_compromise_resign_from_cluster_authority,
};
pub use state::{
    MAX_NODE_STATE_TTL, MAX_TRACKED_TREE_WATERMARKS, MAX_WATERMARKS_PER_NODE,
    NODE_STATE_PAYLOAD_TYPE, NodeKeyRevocationList, NodeStateError, NodeStateSigner,
    NodeStateVerifier, SignedNodeState, TreeSecurityState, VerifiedNodeState, verify_node_state,
};
pub use time::{
    AuthenticatedTimeGuard, FreshnessStatement, MAX_AUTH_TIME_SKEW, MAX_FRESHNESS_CHALLENGE_AGE,
    NTS_SAMPLE_DOMAIN, PersistedTimeWatermark, SignedNtsSample, TimeError, TimeSourceKind,
    sign_freshness_statement,
};
