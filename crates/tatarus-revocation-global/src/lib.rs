//! Phase 2 Enterprise global revocation tier, two-person partition mode, and
//! 60-second cross-cluster kill drill (`RMP-059`, `RMP-065`, `DEP-072`,
//! `DEP-074`, `DEP-206`, `DEP-207`, `DEP-233`, `DEP-234`, `DEP-268`,
//! `OBS-161`, `OPS-026`, `OPS-086`, `OPS-121`).
//!
//! # Status: library-only
//!
//! No binary in this repository links this crate, so nothing it implements is in
//! force in a deployment built from this repository. See
//! `docs/kernel/crate-status.md`.

mod coverage;
pub mod drill;
pub mod partition;
pub mod tier;

pub use coverage::{ClusterDrillError, ClusterDrillReport, ClusterDrills};
pub use drill::{
    CROSS_CLUSTER_DRILL_INTERVAL, CrossClusterKillDrill, DRILL_STALENESS_LIMIT, KillDrillError,
    KillDrillReport, KillDrillSample, MAX_DRILL_SAMPLES, NOT_APPLIED_LATENCY_MS,
    ROLLING_REPORT_WINDOW,
};
pub use partition::{
    MAX_PARTITION_MODE_TTL, MIN_PARTITION_SIGNERS, PARTITION_DECLARATION_DOMAIN,
    PARTITION_REVIEW_DOMAIN, PartitionDeclaration, PartitionModeController, PartitionModeError,
    PartitionReviewRecord, PartitionReviewSignature, PartitionSignature, ReviewRole,
    post_use_review_transcript, sign_partition_declaration, sign_post_use_review,
};
pub use tatarus_revocation::{Freshness, Operation};
pub use tier::{
    AuthoritativeRead, ClusterAdmission, ClusterCall, ClusterRevocationNode,
    GLOBAL_REVOCATION_DOMAIN, GlobalRevocationTier, GlobalRevocationView, GlobalTierError,
    KillDispatchReceipt, KillPropagationStatus, MAX_GLOBAL_KILL_PROPAGATION, MAX_PENDING_OUTBOX,
    MAX_REGION_NAME_LEN, MIN_GLOBAL_REGIONS, MonotonicClock, RegionHealth, RevocationTarget,
    SignedGlobalRevocation, TreeFacts, normalize_region_name,
};
