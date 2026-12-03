//! Data zones, taint, argument provenance and spotlighting (spec: *Inspection*
//! and *Data protection*; principles 5, 6 and 9).
//!
//! Everything here is deterministic and model-free: it decides what content
//! may instruct, what a tree has read, and which calls a person must approve
//! because of it. Classifier verdicts may only *raise* taint or restrict.

mod blocks;
mod provenance;
mod spotlight;
mod taint;
mod zone;

pub use blocks::{BlockLedger, Isolation, normalize_block};
pub use provenance::{
    IdentifierKind, MAX_INDEXED_PER_TREE, MIN_TRUSTED_LEN, ProvenanceIndex, entropy_bits_per_char,
    is_distinctive, normalize,
};
pub use spotlight::{DATAMARK, SpotlightMode, Spotlighter, neutralize};
pub use taint::{
    ActionClass, AgentReach, Autonomy, CallFacts, Effect, LEASE_MARGIN_MS, LeaseView, ReadLeases,
    SINK_WAIT_MS, Taint, TaintCopy, TaintRule, TaintVerdict, effective_taint, evaluate,
    static_floor,
};
pub use zone::{
    InputMethod, PastedContent, TrustTier, Zone, agent_message_zone, apply_cooperative_label,
    earn_z1, memory_write_zone, source_zone, user_block_zone,
};
