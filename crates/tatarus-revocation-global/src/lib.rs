//! Phase 2 Enterprise global revocation tier, two-person partition mode, and
//! 60-second cross-cluster kill drill (`RMP-059`, `RMP-065`, `DEP-072`,
//! `DEP-074`, `DEP-206`, `DEP-207`, `DEP-233`, `DEP-234`, `DEP-268`,
//! `OBS-161`, `OPS-026`, `OPS-086`, `OPS-121`).

pub mod drill;
pub mod partition;
pub mod tier;

pub use drill::{
    CROSS_CLUSTER_DRILL_INTERVAL, CrossClusterKillDrill, KillDrillOutcome, KillDrillReport,
    KillDrillSample, MAX_DRILL_SAMPLES, MAX_DRILL_STALENESS, ROLLING_REPORT_WINDOW,
};
pub use partition::{
    MAX_PARTITION_MODE_TTL, MIN_PARTITION_SIGNERS, PARTITION_DECLARATION_DOMAIN,
    PARTITION_REVIEW_DOMAIN, PartitionDeclaration, PartitionModeController, PartitionModeError,
    PartitionOperatorRole, PartitionReviewRecord, PartitionReviewSignature, PartitionSignature,
    post_use_review_transcript, sign_partition_declaration, sign_post_use_review,
};
pub use tier::{
    ClusterFreshness, ClusterRevocationNode, GLOBAL_REVOCATION_DOMAIN, GlobalRevocationTier,
    GlobalTierError, KillDispatchReceipt, KillPropagationStatus, MAX_GLOBAL_KILL_PROPAGATION,
    MAX_PENDING_OUTBOX, MIN_GLOBAL_REGIONS, RegionHealth, RevocationCheckOutcome, RevocationTarget,
    SignedGlobalRevocation, normalize_region_id,
};
