//! Per-call handle lifecycle.
//!
//! Each inbound call receives a [`CallHandle`] that tracks its state
//! from arrival through completion. The handle carries the opaque
//! credential token that the egress point will inject into outbound
//! requests on behalf of this call.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};

/// Lifecycle state of a single call through the shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandleState {
    /// Accepted and waiting for the tool server to process.
    Active,
    /// The tool server returned a response.
    Completed,
    /// The deadline fired before the tool server responded.
    DeadlineExceeded,
    /// The call was revoked (workload or tree revocation).
    Revoked,
}

/// A per-call credential handle.
///
/// Created when the shim accepts an inbound call and destroyed when the
/// call completes or is killed. The `credential_token` is an opaque
/// reference that the egress boundary uses to look up the real secret;
/// the tool server never sees the real credential.
#[derive(Clone)]
pub struct CallHandle {
    /// Identity of the caller's delegation tree.
    tree_id: SpiffeId,
    /// Opaque credential reference for egress injection.
    credential_token: Sha256Digest,
    /// When this handle was created.
    created_at: UnixMillis,
    /// Absolute deadline (created_at + config.deadline_ms).
    deadline: UnixMillis,
    /// Current state.
    state: HandleState,
}

impl std::fmt::Debug for CallHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallHandle")
            .field("created_at", &self.created_at)
            .field("deadline", &self.deadline)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl CallHandle {
    /// Creates a new active handle.
    #[must_use]
    pub fn new(
        tree_id: SpiffeId,
        credential_token: Sha256Digest,
        now: UnixMillis,
        deadline_ms: u64,
    ) -> Self {
        let deadline_offset = i64::try_from(deadline_ms.min(i64::MAX as u64)).unwrap_or(i64::MAX);
        Self {
            tree_id,
            credential_token,
            created_at: now,
            deadline: UnixMillis(now.as_millis().saturating_add(deadline_offset)),
            state: HandleState::Active,
        }
    }

    /// The caller's delegation tree identity.
    #[must_use]
    pub fn tree_id(&self) -> &SpiffeId {
        &self.tree_id
    }

    /// The opaque credential token for egress injection.
    #[must_use]
    pub fn credential_token(&self) -> &Sha256Digest {
        &self.credential_token
    }

    /// When the handle was created.
    #[must_use]
    pub fn created_at(&self) -> UnixMillis {
        self.created_at
    }

    /// The absolute deadline for this call.
    #[must_use]
    pub fn deadline(&self) -> UnixMillis {
        self.deadline
    }

    /// Current lifecycle state.
    #[must_use]
    pub fn state(&self) -> HandleState {
        self.state
    }

    /// Whether the call is still active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.state == HandleState::Active
    }

    /// Whether the deadline has passed.
    #[must_use]
    pub fn is_expired(&self, now: UnixMillis) -> bool {
        now.as_millis() >= self.deadline.as_millis()
    }

    /// Marks the call as completed. Returns `false` if already
    /// completed or killed.
    pub fn complete(&mut self) -> bool {
        if self.state != HandleState::Active {
            return false;
        }
        self.state = HandleState::Completed;
        true
    }

    /// Marks the call as deadline-exceeded. Returns `false` if already
    /// completed or killed.
    pub fn expire(&mut self) -> bool {
        if self.state != HandleState::Active {
            return false;
        }
        self.state = HandleState::DeadlineExceeded;
        true
    }

    /// Marks the call as revoked. Returns `false` if already completed
    /// or killed.
    pub fn revoke(&mut self) -> bool {
        if self.state != HandleState::Active {
            return false;
        }
        self.state = HandleState::Revoked;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/tree/t1").expect("valid")
    }

    fn token() -> Sha256Digest {
        Sha256Digest::from_bytes([42; 32])
    }

    #[test]
    fn new_handle_is_active() {
        let h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
        assert!(h.is_active());
        assert_eq!(h.state(), HandleState::Active);
        assert_eq!(h.deadline().as_millis(), 31_000);
    }

    #[test]
    fn complete_transitions_once() {
        let mut h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
        assert!(h.complete());
        assert_eq!(h.state(), HandleState::Completed);
        assert!(!h.complete());
    }

    #[test]
    fn expire_transitions_once() {
        let mut h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
        assert!(h.expire());
        assert_eq!(h.state(), HandleState::DeadlineExceeded);
        assert!(!h.expire());
        assert!(!h.revoke());
    }

    #[test]
    fn revoke_transitions_once() {
        let mut h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
        assert!(h.revoke());
        assert_eq!(h.state(), HandleState::Revoked);
        assert!(!h.complete());
    }

    #[test]
    fn is_expired_checks_deadline() {
        let h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
        assert!(!h.is_expired(UnixMillis(30_999)));
        assert!(h.is_expired(UnixMillis(31_000)));
        assert!(h.is_expired(UnixMillis(31_001)));
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn tree() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/tree/prop").expect("valid")
    }

    fn token() -> Sha256Digest {
        Sha256Digest::from_bytes([99; 32])
    }

    proptest! {
        #[test]
        fn deadline_is_always_at_or_after_creation(
            start in 0i64..=i64::MAX / 2,
            deadline_ms in 0u64..=u64::MAX / 2,
        ) {
            let h = CallHandle::new(tree(), token(), UnixMillis(start), deadline_ms);
            prop_assert!(h.deadline().as_millis() >= h.created_at().as_millis());
        }

        #[test]
        fn terminal_state_is_irrevocable(
            transition in 0u8..3,
        ) {
            let mut h = CallHandle::new(tree(), token(), UnixMillis(1000), 30_000);
            match transition {
                0 => { h.complete(); },
                1 => { h.expire(); },
                _ => { h.revoke(); },
            }
            prop_assert!(!h.is_active());
            prop_assert!(!h.complete());
            prop_assert!(!h.expire());
            prop_assert!(!h.revoke());
        }

        #[test]
        fn expired_before_deadline_is_false(
            start in 1000i64..=i64::MAX / 2,
            deadline_ms in 1000u64..=1_000_000,
            offset in 0u64..1000,
        ) {
            let h = CallHandle::new(tree(), token(), UnixMillis(start), deadline_ms);
            let check_time = start.saturating_add(
                i64::try_from(offset).unwrap_or(i64::MAX),
            );
            if offset < deadline_ms {
                prop_assert!(!h.is_expired(UnixMillis(check_time)));
            }
        }
    }
}
