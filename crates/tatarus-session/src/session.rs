//! Session lifecycle management.
//!
//! A session binds a user (the [`Subject`]) to a delegation tree ([`Txn`]).
//! When a session is terminated, all tokens in that delegation tree become
//! invalid — enforcement points check the session state before accepting a
//! token.

use serde::{Deserialize, Serialize};
use tatarus_core::{Subject, Txn, UnixMillis};

use crate::error::{SessionError, SessionId};

/// The lifecycle state of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// The session is live and tokens in its tree are valid.
    Active,
    /// The session is paused; new tokens cannot be minted but existing ones
    /// remain valid until they expire naturally.
    Suspended,
    /// The session is permanently ended. All tokens in the tree are invalid.
    Terminated,
}

impl SessionState {
    /// A terminated session cannot transition to any other state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Terminated)
    }

    /// Label for display and error messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Terminated => "terminated",
        }
    }
}

/// Why a session was terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminationReason {
    /// The user ended the session.
    UserInitiated,
    /// A policy violation forced termination.
    PolicyViolation,
    /// The delegation tree expired.
    TreeExpired,
    /// The kill switch was activated.
    KillSwitch,
    /// An administrator ended the session.
    AdminAction,
}

impl TerminationReason {
    /// Label for display.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserInitiated => "user_initiated",
            Self::PolicyViolation => "policy_violation",
            Self::TreeExpired => "tree_expired",
            Self::KillSwitch => "kill_switch",
            Self::AdminAction => "admin_action",
        }
    }
}

/// A session record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Unique session identifier.
    pub session_id: SessionId,
    /// The user principal.
    pub subject: Subject,
    /// The delegation tree this session belongs to.
    pub txn: Txn,
    /// Current lifecycle state.
    pub state: SessionState,
    /// When the session was created.
    pub created_at: UnixMillis,
    /// When the session was terminated, if it has been.
    pub terminated_at: Option<UnixMillis>,
    /// Why the session was terminated, if it has been.
    pub termination_reason: Option<TerminationReason>,
}

impl SessionRecord {
    /// Create a new active session.
    #[must_use]
    pub fn new(session_id: SessionId, subject: Subject, txn: Txn, now: UnixMillis) -> Self {
        Self {
            session_id,
            subject,
            txn,
            state: SessionState::Active,
            created_at: now,
            terminated_at: None,
            termination_reason: None,
        }
    }

    /// Suspend the session.
    ///
    /// # Errors
    /// Returns [`SessionError::Terminated`] if the session is already terminated.
    /// Returns [`SessionError::AlreadyInState`] if the session is already suspended.
    pub fn suspend(&mut self) -> Result<(), SessionError> {
        match self.state {
            SessionState::Terminated => Err(SessionError::Terminated),
            SessionState::Suspended => Err(SessionError::AlreadyInState { state: "suspended" }),
            SessionState::Active => {
                self.state = SessionState::Suspended;
                Ok(())
            }
        }
    }

    /// Resume a suspended session.
    ///
    /// # Errors
    /// Returns [`SessionError::Terminated`] if the session is terminated.
    /// Returns [`SessionError::AlreadyInState`] if the session is already active.
    pub fn resume(&mut self) -> Result<(), SessionError> {
        match self.state {
            SessionState::Terminated => Err(SessionError::Terminated),
            SessionState::Active => Err(SessionError::AlreadyInState { state: "active" }),
            SessionState::Suspended => {
                self.state = SessionState::Active;
                Ok(())
            }
        }
    }

    /// Terminate the session.
    ///
    /// # Errors
    /// Returns [`SessionError::AlreadyInState`] if the session is already terminated.
    pub fn terminate(
        &mut self,
        reason: TerminationReason,
        now: UnixMillis,
    ) -> Result<(), SessionError> {
        if self.state == SessionState::Terminated {
            return Err(SessionError::AlreadyInState {
                state: "terminated",
            });
        }
        self.state = SessionState::Terminated;
        self.terminated_at = Some(now);
        self.termination_reason = Some(reason);
        Ok(())
    }
}

/// Persistent storage for sessions.
///
/// Implementations are responsible for durability and concurrency. This crate
/// provides an in-memory implementation for tests.
pub trait SessionStore {
    /// Create a new session record.
    ///
    /// # Errors
    /// Returns an error if a session with the same ID already exists.
    fn create(&mut self, record: SessionRecord) -> Result<(), SessionError>;

    /// Look up a session by its identifier.
    ///
    /// # Errors
    /// Returns [`SessionError::SessionNotFound`] if no session has this ID.
    fn get(&self, id: &SessionId) -> Result<&SessionRecord, SessionError>;

    /// Terminate a session and return a snapshot of the updated record.
    ///
    /// # Errors
    /// Returns an error if the session is not found or already terminated.
    fn terminate(
        &mut self,
        id: &SessionId,
        reason: TerminationReason,
        now: UnixMillis,
    ) -> Result<(), SessionError>;

    /// Suspend a session.
    ///
    /// # Errors
    /// Returns an error if the session is not found, already suspended or terminated.
    fn suspend(&mut self, id: &SessionId) -> Result<(), SessionError>;

    /// All sessions belonging to a subject.
    fn list_by_subject(&self, subject: &Subject) -> Vec<&SessionRecord>;

    /// All sessions belonging to a delegation tree.
    fn list_by_tree(&self, txn: &Txn) -> Vec<&SessionRecord>;
}

#[cfg(test)]
mod tests {
    use tatarus_core::{Subject, UserHandle};

    use super::*;

    fn test_session_id() -> SessionId {
        SessionId::parse("sess-001").expect("valid id")
    }

    fn test_subject() -> Subject {
        Subject::User(UserHandle::from_bytes([0x42; 8]))
    }

    fn test_txn() -> Txn {
        Txn::from_random([0xAA; 16])
    }

    fn now() -> UnixMillis {
        UnixMillis::from_secs(1_700_000_000)
    }

    #[test]
    fn new_session_is_active() {
        let rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        assert_eq!(rec.state, SessionState::Active);
        assert!(rec.terminated_at.is_none());
        assert!(rec.termination_reason.is_none());
    }

    #[test]
    fn suspend_active_session() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.suspend().expect("should suspend");
        assert_eq!(rec.state, SessionState::Suspended);
    }

    #[test]
    fn resume_suspended_session() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.suspend().expect("should suspend");
        rec.resume().expect("should resume");
        assert_eq!(rec.state, SessionState::Active);
    }

    #[test]
    fn terminate_active_session() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        let term_time = UnixMillis::from_secs(1_700_000_030);
        rec.terminate(TerminationReason::UserInitiated, term_time)
            .expect("should terminate");
        assert_eq!(rec.state, SessionState::Terminated);
        assert_eq!(rec.terminated_at, Some(term_time));
        assert_eq!(
            rec.termination_reason,
            Some(TerminationReason::UserInitiated)
        );
    }

    #[test]
    fn terminate_suspended_session() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.suspend().expect("should suspend");
        let term_time = UnixMillis::from_secs(1_700_000_060);
        rec.terminate(TerminationReason::KillSwitch, term_time)
            .expect("should terminate");
        assert_eq!(rec.state, SessionState::Terminated);
    }

    #[test]
    fn terminated_session_cannot_suspend() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.terminate(TerminationReason::AdminAction, now())
            .expect("should terminate");
        let err = rec.suspend().unwrap_err();
        assert_eq!(err, SessionError::Terminated);
    }

    #[test]
    fn terminated_session_cannot_resume() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.terminate(TerminationReason::AdminAction, now())
            .expect("should terminate");
        let err = rec.resume().unwrap_err();
        assert_eq!(err, SessionError::Terminated);
    }

    #[test]
    fn terminated_session_cannot_terminate_again() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.terminate(TerminationReason::AdminAction, now())
            .expect("should terminate");
        let err = rec
            .terminate(TerminationReason::PolicyViolation, now())
            .unwrap_err();
        assert_eq!(
            err,
            SessionError::AlreadyInState {
                state: "terminated"
            }
        );
    }

    #[test]
    fn double_suspend_rejected() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        rec.suspend().expect("first suspend");
        let err = rec.suspend().unwrap_err();
        assert_eq!(err, SessionError::AlreadyInState { state: "suspended" });
    }

    #[test]
    fn double_resume_rejected() {
        let mut rec = SessionRecord::new(test_session_id(), test_subject(), test_txn(), now());
        let err = rec.resume().unwrap_err();
        assert_eq!(err, SessionError::AlreadyInState { state: "active" });
    }

    #[test]
    fn session_id_validation() {
        assert!(SessionId::parse("valid-id_01.test").is_ok());
        assert!(SessionId::parse("").is_err());
        assert!(SessionId::parse("has space").is_err());
        assert!(SessionId::parse(&"a".repeat(129)).is_err());
        assert!(SessionId::parse(&"a".repeat(128)).is_ok());
    }
}
