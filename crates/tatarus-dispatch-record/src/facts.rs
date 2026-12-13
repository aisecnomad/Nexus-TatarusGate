//! What the Engine knows about a call that the forward does not carry, and
//! the recorder's configuration.

use std::time::Duration;

use tatarus_core::{
    BackendName, ResourceUri, Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis,
};
use tatarus_pep::Target;
use tatarus_wal::statement::BundleVersions;

/// The default longest time a recorded call may be given to end, from the
/// moment its intent is written.
pub const DEFAULT_MAX_CALL_WINDOW: Duration = Duration::from_secs(15 * 60);

/// The longest call window a recorder may be configured with. An intent's
/// deadline is when reconciliation starts counting towards reporting it as
/// having no outcome, so an unbounded deadline would hide an orphaned intent
/// indefinitely.
pub const MAX_CALL_WINDOW_CEILING: Duration = Duration::from_secs(60 * 60);

/// Which forwarded calls must have a durable intent before their payload is
/// released.
///
/// Both policies cover every high-impact call the specification names. The
/// default records every call. Both policies require an intent whenever
/// the Engine used a task grant or the call carries an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordPolicy {
    /// Every forwarded call is recorded.
    #[default]
    EveryCall,
    /// A call is recorded when its outcome must be resolved before a retry:
    /// it can change state, or it is in a high-impact action class (see
    /// [`Target::outcome_must_be_resolved`]). A model route in a high-impact
    /// class is recorded under this policy, because the freshness ladder's
    /// exception for model routes does not reach the record.
    StateChangingOrHighImpact,
}

impl RecordPolicy {
    /// Whether a call to `target` must be recorded before it is sent.
    #[must_use]
    pub fn requires(self, target: &Target, facts: &IntentFacts) -> bool {
        match self {
            Self::EveryCall => true,
            Self::StateChangingOrHighImpact => {
                target.outcome_must_be_resolved()
                    || facts.approval_h.is_some()
                    || facts.task_grant.is_some()
            }
        }
    }
}

/// Why a recorder configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The call window is zero or above [`MAX_CALL_WINDOW_CEILING`].
    #[error("the call window must be above zero and at most one hour")]
    CallWindow,
}

/// How a [`DispatchRecorder`](crate::DispatchRecorder) decides which calls to
/// record and which deadlines to accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecorderConfig {
    policy: RecordPolicy,
    max_call_window: Duration,
}

impl RecorderConfig {
    /// A configuration with `policy` that accepts call deadlines up to
    /// `max_call_window` after the intent is written.
    ///
    /// # Errors
    /// Returns [`ConfigError::CallWindow`] when the window is zero or above
    /// [`MAX_CALL_WINDOW_CEILING`].
    pub fn new(policy: RecordPolicy, max_call_window: Duration) -> Result<Self, ConfigError> {
        if max_call_window.is_zero() || max_call_window > MAX_CALL_WINDOW_CEILING {
            return Err(ConfigError::CallWindow);
        }
        Ok(Self {
            policy,
            max_call_window,
        })
    }

    /// Which calls are recorded.
    #[must_use]
    pub const fn policy(&self) -> RecordPolicy {
        self.policy
    }

    /// The longest call window accepted.
    #[must_use]
    pub const fn max_call_window(&self) -> Duration {
        self.max_call_window
    }
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            policy: RecordPolicy::default(),
            max_call_window: DEFAULT_MAX_CALL_WINDOW,
        }
    }
}

/// The Engine's facts for the WAL. The destination and versions must agree
/// with the [`Forward`](tatarus_pep::Forward) that carries the request.
///
/// The operation ID, the writing node, the time, the request digest and the
/// high-impact flag are not here: the recorder takes them from the forward,
/// its own node key, its clock and the payload, so that a caller cannot make
/// the intent describe another call than the one that is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentFacts {
    /// The delegation tree the call belongs to.
    pub txn: Txn,
    /// The originating principal.
    pub sub: Subject,
    /// The workload that made the call.
    pub actor: SpiffeId,
    /// The Registry entry of the target.
    pub backend: BackendName,
    /// The tool called.
    pub tool: ToolName,
    /// The target's resource URI.
    pub target: ResourceUri,
    /// The digest of the idempotency key, if the request has one. The key
    /// itself is never recorded.
    pub idempotency_key_digest: Option<Sha256Digest>,
    /// The digest of the tool definition the call was checked against.
    pub tool_pin: Sha256Digest,
    /// The version of the Registry entry the decision used.
    pub registry_version: u64,
    /// The versions of the policy bundles the decision used.
    pub policy_bundle_versions: BundleVersions,
    /// The sequence number of the revocation list the node held.
    pub revocation_seq: u64,
    /// When the call must have ended. It must be after the moment the intent
    /// is written and within the recorder's call window.
    pub call_deadline: UnixMillis,
    /// The digest H of the approved request, if the call was approved.
    pub approval_h: Option<Sha256Digest>,
    /// Original issuer evidence verified by the Engine. This is recorded on
    /// a quorum before the dispatch intent, never accepted as a bare digest.
    pub task_grant: Option<Box<tatarus_core::SignedTaskGrant>>,
}
