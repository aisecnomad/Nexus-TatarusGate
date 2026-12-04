//! The default limits, in one place.
//!
//! Each constant is a number the architecture specification states. Those the
//! specification marks as "proposed" are marked the same way here: they are
//! starting values to be confirmed by measurement. Where a deployment may
//! change a value, the direction it may move in is stated, and code that reads
//! configuration clamps to it.
//!
//! Values the specification does not give are in [`implementation`], apart
//! from the rest, so nobody mistakes an implementation choice for a
//! requirement.

use std::time::Duration;

/// One mebibyte, in bytes.
pub const MIB: usize = 1024 * 1024;

/// Delegation tokens and delegation trees.
pub mod delegation {
    use std::time::Duration;

    /// The longest life of any delegation token. Also the mint bound of the
    /// kill switch: a kill that never arrives still takes effect within this.
    pub const TOKEN_MAX_TTL: Duration = Duration::from_secs(60);
    /// How long a delegation tree lives unless its root asks for less.
    pub const TREE_DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);
    /// The longest life of any delegation tree.
    pub const TREE_MAX_TTL: Duration = Duration::from_secs(8 * 60 * 60);
    /// How many delegations to another agent a new tree may make.
    pub const HOPS_DEFAULT: u8 = 2;
    /// The largest hop budget any tree may be given.
    pub const HOPS_CEILING: u8 = 3;
    /// How many calls a tree may make (`callsPerTxn`).
    pub const CALLS_PER_TREE: u32 = 200;
    /// How many roots a workload may start for itself in an hour. A Registry
    /// entry may set its own cap.
    pub const SELF_STARTED_ROOTS_PER_HOUR: u32 = 20;
    /// How many roots the edge may start in an hour for one user, and for one
    /// client (`rootsPerUserHour`, proposed).
    pub const ROOTS_PER_USER_HOUR: u32 = 60;
    /// For how long the Token Service accepts an enforcement point's word for
    /// who the actor is. The window opens at the root and reopens whenever the
    /// agent proves possession itself.
    pub const RENEWAL_WINDOW: Duration = Duration::from_secs(15 * 60);
    /// How long a taint window lasts on a workload instance (`taintWindow`).
    /// A Registry entry may lengthen it and may never shorten it.
    pub const TAINT_WINDOW: Duration = Duration::from_secs(15 * 60);
    /// How many tokens a second one caller may ask the Token Service for.
    pub const TOKENS_PER_SECOND_PER_CALLER: u32 = 50;
    /// How many delegations an hour may descend from one root.
    pub const DELEGATIONS_PER_HOUR_PER_ROOT: u32 = 500;
}

/// Human approval.
pub mod approval {
    use std::time::Duration;

    /// Ticket lifetime when one approver must sign.
    pub const TICKET_TTL_ONE_APPROVER: Duration = Duration::from_secs(15 * 60);
    /// Ticket lifetime when two approvers must sign.
    pub const TICKET_TTL_TWO_APPROVERS: Duration = Duration::from_secs(30 * 60);
    /// The longest ticket lifetime, on a route marked asynchronous.
    pub const TICKET_TTL_ASYNC_MAX: Duration = Duration::from_secs(24 * 60 * 60);
    /// How old a signing challenge may be, counted from when the signing page
    /// loaded. Bounds the age of a signature.
    pub const CHALLENGE_FRESHNESS: Duration = Duration::from_secs(5 * 60);
    /// How many approvals one delegation tree may have pending.
    pub const PENDING_PER_TREE: u32 = 3;
    /// Approval requests an hour per requesting agent (proposed).
    pub const REQUESTS_PER_AGENT_HOUR: u32 = 12;
    /// Approval requests an hour per user (proposed).
    pub const REQUESTS_PER_USER_HOUR: u32 = 12;
    /// Approval requests an hour per team (proposed).
    pub const REQUESTS_PER_TEAM_HOUR: u32 = 60;
    /// Pending tickets per approver group. Beyond it the lowest lane is
    /// refused as an outage and the refusal is counted.
    pub const PENDING_PER_APPROVER_GROUP: u32 = 10;
    /// A request identical to one denied within this window is denied without
    /// asking anyone.
    pub const DUPLICATE_DENIAL_WINDOW: Duration = Duration::from_secs(15 * 60);
    /// The length of the approval code, in characters.
    pub const CODE_LENGTH: usize = 8;
}

/// Revocation, freshness and the degradation ladder.
pub mod freshness {
    use std::time::Duration;

    /// How often the Revocation service signs a freshness timestamp.
    pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
    /// Staleness at which a gateway raises a warning: half its budget.
    pub const GATEWAY_WARNING: Duration = Duration::from_millis(2_500);
    /// Staleness at which a gateway refuses high-impact calls and new
    /// delegations.
    pub const GATEWAY_RESTRICTED: Duration = Duration::from_secs(5);
    /// Staleness at which a gateway's partition is called sustained and the
    /// on-call operator is paged.
    pub const GATEWAY_SUSTAINED_PARTITION: Duration = Duration::from_secs(30);
    /// Staleness at which a gateway refuses every write and every new tree.
    pub const GATEWAY_CONTAINED: Duration = Duration::from_secs(15 * 60);
    /// How often a node that pulls asks for the list and the timestamp.
    pub const PULL_INTERVAL: Duration = Duration::from_secs(10);
    /// Staleness budget of a sidecar that pulls.
    pub const PULLING_SIDECAR_RESTRICTED: Duration = Duration::from_secs(60);
    /// Staleness budget of middleware and hook daemons, after which they deny
    /// where they would have asked.
    pub const COOPERATIVE_RESTRICTED: Duration = Duration::from_secs(15 * 60);
    /// A node whose clock differs from the signed time in a heartbeat by more
    /// than this marks itself stale.
    pub const MAX_CLOCK_SKEW: Duration = Duration::from_millis(500);
    /// How long every Engine has to start running a published policy bundle
    /// (proposed), counted from the publication time the timestamp names.
    pub const BUNDLE_ROLLOUT_WINDOW: Duration = Duration::from_secs(15 * 60);
    /// How often an open stream is authorised again on the server side.
    pub const STREAM_REAUTHORIZE_INTERVAL: Duration = Duration::from_secs(60);
    /// The longest life of any stream.
    pub const STREAM_MAX_LIFE: Duration = Duration::from_secs(60 * 60);
}

/// Receipts, the Receipt WAL and the node's audit chain.
pub mod audit {
    use std::time::Duration;

    /// The deadline of a synchronous write to the Receipt WAL. A write that
    /// misses it fails the call as an outage: nothing runs unrecorded.
    pub const WAL_WRITE_DEADLINE: Duration = Duration::from_millis(15);
    /// The target for the same write at the 99th percentile.
    pub const WAL_WRITE_TARGET_P99: Duration = Duration::from_millis(5);
    /// How often a node signs a Merkle checkpoint over its chain. Also the
    /// tamper window of a node's standard receipts.
    pub const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(10);
    /// Checkpoint lag at which an alert fires (proposed).
    pub const CHECKPOINT_LAG_ALERT: Duration = Duration::from_secs(30);
    /// Spool fill, in percent, at which the first alert fires.
    pub const SPOOL_ALERT_PERCENT: u8 = 70;
    /// Spool fill, in percent, at which the second alert fires.
    pub const SPOOL_CRITICAL_PERCENT: u8 = 90;
    /// An intent with no outcome is reported this long after its call
    /// deadline (proposed).
    pub const INTENT_WITHOUT_OUTCOME_AFTER: Duration = Duration::from_secs(5 * 60);
    /// The longest life of a node's audit key.
    pub const NODE_AUDIT_KEY_MAX_LIFE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
    /// How long receipts, approvals and approval assertions are kept.
    pub const RECEIPT_RETENTION: Duration = Duration::from_secs(400 * 24 * 60 * 60);
    /// How long request logs are kept.
    pub const REQUEST_LOG_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
}

/// Key lifetimes.
pub mod keys {
    use std::time::Duration;

    /// How long a working key certified by the key manager is valid: the
    /// Token Service's signing key and the Revocation service's keys.
    pub const WORKING_KEY_TTL: Duration = Duration::from_secs(12 * 60 * 60);
    /// How often the Token Service's issuer key rotates.
    pub const ISSUER_KEY_ROTATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
    /// How long before first use the next issuer key is published.
    pub const ISSUER_KEY_PUBLISH_AHEAD: Duration = Duration::from_secs(24 * 60 * 60);
    /// How long an unwrapped data key may stay cached.
    pub const DATA_KEY_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
    /// The epoch of the keys derived for one node or pool: the argument-hash
    /// key and the session-sealing key.
    pub const DERIVED_KEY_EPOCH: Duration = Duration::from_secs(24 * 60 * 60);
    /// How long a workload certificate (X.509-SVID) is valid.
    pub const SVID_TTL: Duration = Duration::from_secs(60 * 60);
}

/// Request and response sizes per route class.
pub mod size {
    use super::MIB;

    /// Largest MCP control or `tools/call` request.
    pub const MCP_REQUEST_MAX: usize = MIB;
    /// Largest MCP response that is inspected. It is buffered and scanned
    /// whole.
    pub const MCP_RESPONSE_MAX: usize = 4 * MIB;
    /// Largest A2A JSON-RPC request.
    pub const A2A_REQUEST_MAX: usize = 2 * MIB;
    /// Largest A2A JSON-RPC response that is inspected.
    pub const A2A_RESPONSE_MAX: usize = 4 * MIB;
    /// Largest text inference request.
    pub const LLM_TEXT_REQUEST_MAX: usize = 16 * MIB;
    /// Largest image, audio or video inference request.
    pub const LLM_MEDIA_REQUEST_MAX: usize = 32 * MIB;
}

/// Deadlines on dependencies. A dependency that misses its deadline is an
/// outage, reported as 503, and never an allow.
pub mod deadline {
    use std::time::Duration;

    /// The Engine, as seen from an enforcement point.
    pub const ENGINE: Duration = Duration::from_millis(20);
    /// The Token Service.
    pub const TOKEN_SERVICE: Duration = Duration::from_millis(250);
    /// A vault adapter or the Token Vault.
    pub const VAULT: Duration = Duration::from_millis(250);
    /// The relationship store.
    pub const RELATIONSHIP_STORE: Duration = Duration::from_millis(50);
    /// The external policy advisor on the same host.
    pub const POLICY_ADVISOR_LOCAL: Duration = Duration::from_millis(5);
    /// The longest deadline of a remote external policy advisor.
    pub const POLICY_ADVISOR_REMOTE_MAX: Duration = Duration::from_millis(50);
    /// The fast-path inspection service, in each direction.
    pub const FAST_PATH: Duration = Duration::from_millis(250);
    /// The deep-path auditor, inline.
    pub const DEEP_PATH_INLINE: Duration = Duration::from_millis(1_000);
    /// The deep-path auditor, in hold mode, before a pending ticket is
    /// returned.
    pub const DEEP_PATH_HOLD: Duration = Duration::from_millis(2_000);
    /// The counter store.
    pub const COUNTER_STORE: Duration = Duration::from_millis(10);
    /// PostgreSQL.
    pub const POSTGRES: Duration = Duration::from_millis(50);
    /// One call to a sandboxed tool server.
    pub const SANDBOX_CALL: Duration = Duration::from_secs(30);
}

/// Tool and prompt pinning.
pub mod pin {
    use std::time::Duration;

    /// How old a verified tool list may be before it is verified again
    /// (`pinMaxAge`, proposed).
    pub const MAX_AGE: Duration = Duration::from_secs(5 * 60);
    /// How long two digests may be accepted for one tool while its definition
    /// is being re-pinned.
    pub const DUAL_DIGEST_MAX: Duration = Duration::from_secs(7 * 24 * 60 * 60);
}

/// How long a graceful drain may take.
pub const GRACEFUL_DRAIN: Duration = Duration::from_secs(10 * 60);

/// Values the specification does not state. Each is this implementation's
/// choice, with its reason, and may be changed without changing a requirement.
pub mod implementation {
    use std::time::Duration;

    /// Deepest JSON nesting accepted in a request. The specification asks for
    /// tiered depth limits and gives no number. 64 is deeper than any tool
    /// schema seen in practice and shallow enough that no parser recurses far.
    pub const JSON_MAX_DEPTH: usize = 64;
    /// Most JSON values (scalars, arrays, objects and members) accepted in one
    /// request. Bounds work done per byte against inputs such as a megabyte of
    /// `[[[[`.
    pub const JSON_MAX_NODES: usize = 200_000;
    /// How far the `iat` of a DPoP proof or a signed request may be from the
    /// verifier's clock. The specification gives 60 seconds for partner
    /// message signatures; the same bound is used for every request-bound
    /// proof.
    pub const PROOF_MAX_AGE: Duration = Duration::from_secs(60);
    /// The `Retry-After` value, in seconds, sent with an outage when no better
    /// estimate exists.
    pub const DEFAULT_RETRY_AFTER_SECS: u32 = 1;
}

// The relations between limits are checked when the crate is compiled, so a
// change that breaks one cannot build.
const _: () = {
    // An alert fires at half the staleness budget.
    assert!(
        freshness::GATEWAY_WARNING.as_millis() * 2 == freshness::GATEWAY_RESTRICTED.as_millis()
    );
    // The ladder only tightens as staleness grows.
    assert!(freshness::GATEWAY_WARNING.as_millis() < freshness::GATEWAY_RESTRICTED.as_millis());
    assert!(
        freshness::GATEWAY_RESTRICTED.as_millis()
            < freshness::GATEWAY_SUSTAINED_PARTITION.as_millis()
    );
    assert!(
        freshness::GATEWAY_SUSTAINED_PARTITION.as_millis()
            < freshness::GATEWAY_CONTAINED.as_millis()
    );
    // A token never outlives its tree, and a tree has a ceiling.
    assert!(delegation::TOKEN_MAX_TTL.as_secs() < delegation::TREE_DEFAULT_TTL.as_secs());
    assert!(delegation::TREE_DEFAULT_TTL.as_secs() <= delegation::TREE_MAX_TTL.as_secs());
    assert!(delegation::HOPS_DEFAULT <= delegation::HOPS_CEILING);
    // The WAL target is inside its deadline.
    assert!(audit::WAL_WRITE_TARGET_P99.as_millis() < audit::WAL_WRITE_DEADLINE.as_millis());
    // A stream is authorised again well within its life.
    assert!(
        freshness::STREAM_REAUTHORIZE_INTERVAL.as_secs() < freshness::STREAM_MAX_LIFE.as_secs()
    );
};
