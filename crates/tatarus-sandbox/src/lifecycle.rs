//! Sandbox lifecycle: the state machine a sandbox pod follows from creation
//! to termination.
//!
//! The lifecycle is a strict linear progression: `Pending` → `Running` →
//! `Terminated`. There is no restart: a terminated sandbox is gone, and a
//! new one is provisioned if needed. This matches the security invariant
//! that a revoked workload's sandbox is terminated, not recycled (SBX-038).

use serde::{Deserialize, Serialize};
use tatarus_core::{SpiffeId, UnixMillis};

/// The state a sandbox pod is in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum PodState {
    /// The pod has been requested but is not yet running.
    Pending {
        /// When the sandbox was requested.
        requested_at: UnixMillis,
    },
    /// The pod is running and accepting calls.
    Running {
        /// When the sandbox became ready.
        started_at: UnixMillis,
        /// The SPIFFE ID assigned to this pod (SBX-014).
        pod_identity: SpiffeId,
    },
    /// The pod has been terminated.
    Terminated {
        /// When the sandbox was terminated.
        terminated_at: UnixMillis,
        /// Why it was terminated.
        reason: TerminationReason,
    },
}

/// Why a sandbox was terminated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    /// The workload was revoked (SBX-038).
    WorkloadRevoked,
    /// The per-txn sandbox's transaction was revoked (SBX-041).
    TxnRevoked,
    /// The per-call deadline expired (SBX-020).
    DeadlineExceeded,
    /// An operator or controller requested termination.
    OperatorKill,
    /// The pod failed its health check.
    HealthCheckFailed,
}

/// Why a state transition was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    /// Tried to start an already-running or terminated pod.
    #[error("cannot start: pod is in state {current}")]
    NotPending {
        /// The current state description.
        current: &'static str,
    },
    /// Tried to terminate a pod that is already terminated.
    #[error("cannot terminate: pod is already terminated")]
    AlreadyTerminated,
    /// Tried to terminate a pod that hasn't started yet.
    #[error("cannot terminate: pod is still pending")]
    StillPending,
}

impl PodState {
    /// Transitions from `Pending` to `Running`.
    ///
    /// # Errors
    /// Returns [`TransitionError::NotPending`] if the pod is not `Pending`.
    pub fn start(
        &mut self,
        started_at: UnixMillis,
        pod_identity: SpiffeId,
    ) -> Result<(), TransitionError> {
        match self {
            Self::Pending { .. } => {
                *self = Self::Running {
                    started_at,
                    pod_identity,
                };
                Ok(())
            }
            Self::Running { .. } => Err(TransitionError::NotPending { current: "running" }),
            Self::Terminated { .. } => {
                Err(TransitionError::NotPending {
                    current: "terminated",
                })
            }
        }
    }

    /// Transitions from `Running` to `Terminated`.
    ///
    /// # Errors
    /// Returns an error if the pod is not `Running`.
    pub fn terminate(
        &mut self,
        terminated_at: UnixMillis,
        reason: TerminationReason,
    ) -> Result<(), TransitionError> {
        match self {
            Self::Running { .. } => {
                *self = Self::Terminated {
                    terminated_at,
                    reason,
                };
                Ok(())
            }
            Self::Pending { .. } => Err(TransitionError::StillPending),
            Self::Terminated { .. } => Err(TransitionError::AlreadyTerminated),
        }
    }

    /// Whether the pod is in the `Running` state.
    #[must_use]
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    /// Whether the pod has been terminated.
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        matches!(self, Self::Terminated { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spiffe() -> SpiffeId {
        SpiffeId::parse("spiffe://example.com/sandbox/pod-1").unwrap()
    }

    #[test]
    fn happy_path_lifecycle() {
        let mut pod = PodState::Pending {
            requested_at: UnixMillis(1_000),
        };
        assert!(!pod.is_running());
        assert!(!pod.is_terminated());

        pod.start(UnixMillis(2_000), spiffe()).unwrap();
        assert!(pod.is_running());

        pod.terminate(UnixMillis(3_000), TerminationReason::DeadlineExceeded)
            .unwrap();
        assert!(pod.is_terminated());
    }

    #[test]
    fn cannot_start_twice() {
        let mut pod = PodState::Pending {
            requested_at: UnixMillis(1_000),
        };
        pod.start(UnixMillis(2_000), spiffe()).unwrap();
        assert!(pod.start(UnixMillis(3_000), spiffe()).is_err());
    }

    #[test]
    fn cannot_terminate_pending() {
        let mut pod = PodState::Pending {
            requested_at: UnixMillis(1_000),
        };
        assert!(matches!(
            pod.terminate(UnixMillis(2_000), TerminationReason::OperatorKill),
            Err(TransitionError::StillPending)
        ));
    }

    #[test]
    fn cannot_terminate_twice() {
        let mut pod = PodState::Pending {
            requested_at: UnixMillis(1_000),
        };
        pod.start(UnixMillis(2_000), spiffe()).unwrap();
        pod.terminate(UnixMillis(3_000), TerminationReason::WorkloadRevoked)
            .unwrap();
        assert!(matches!(
            pod.terminate(UnixMillis(4_000), TerminationReason::OperatorKill),
            Err(TransitionError::AlreadyTerminated)
        ));
    }
}
