//! Start-up handshake between the middleware adapter and its Engine.
//!
//! When the agent starts, the adapter registers with its Engine over
//! the local Unix socket. The registration carries the adapter's
//! version, its agent identity, and a nonce. The Engine returns a
//! session token that the adapter includes on every subsequent call.
//!
//! A gateway can refuse traffic from an agent whose adapter has not
//! registered: the Engine publishes the set of registered adapters
//! for the gateway to check.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};

/// A registration request from the adapter to its Engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    /// The agent's workload identity.
    agent_id: SpiffeId,
    /// The adapter library version.
    adapter_version: String,
    /// A client-generated nonce to prevent replay.
    nonce: Sha256Digest,
    /// When the agent started.
    started_at: UnixMillis,
}

impl Registration {
    /// Creates a registration request.
    pub fn new(
        agent_id: SpiffeId,
        adapter_version: String,
        nonce: Sha256Digest,
        started_at: UnixMillis,
    ) -> Result<Self, HandshakeError> {
        if adapter_version.is_empty() {
            return Err(HandshakeError::EmptyVersion);
        }
        Ok(Self {
            agent_id,
            adapter_version,
            nonce,
            started_at,
        })
    }

    /// The agent identity.
    #[must_use]
    pub fn agent_id(&self) -> &SpiffeId {
        &self.agent_id
    }

    /// The adapter version string.
    #[must_use]
    pub fn adapter_version(&self) -> &str {
        &self.adapter_version
    }

    /// The registration nonce.
    #[must_use]
    pub fn nonce(&self) -> &Sha256Digest {
        &self.nonce
    }

    /// When the agent started.
    #[must_use]
    pub fn started_at(&self) -> UnixMillis {
        self.started_at
    }
}

/// The Engine's response to a registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationAck {
    /// A session token the adapter includes on every Engine call.
    session_token: Sha256Digest,
    /// The Engine's version.
    engine_version: String,
    /// When the session expires (the adapter must re-register).
    expires_at: UnixMillis,
}

impl RegistrationAck {
    /// Creates a registration acknowledgement.
    #[must_use]
    pub fn new(
        session_token: Sha256Digest,
        engine_version: String,
        expires_at: UnixMillis,
    ) -> Self {
        Self {
            session_token,
            engine_version,
            expires_at,
        }
    }

    /// The session token.
    #[must_use]
    pub fn session_token(&self) -> &Sha256Digest {
        &self.session_token
    }

    /// The Engine version.
    #[must_use]
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    /// When the session expires.
    #[must_use]
    pub fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Whether the session has expired as of `now`.
    #[must_use]
    pub fn is_expired(&self, now: UnixMillis) -> bool {
        now.as_millis() >= self.expires_at.as_millis()
    }
}

/// Handshake errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    /// Adapter version is empty.
    #[error("adapter version must not be empty")]
    EmptyVersion,
}

/// The state of the adapter's registration with its Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeState {
    /// Not yet registered.
    Unregistered,
    /// Registration sent, waiting for ack.
    Pending {
        /// The registration that was sent.
        registration: Registration,
    },
    /// Registered and active.
    Active {
        /// The session token from the Engine.
        session_token: Sha256Digest,
        /// When the session expires.
        expires_at: UnixMillis,
    },
    /// Session expired, must re-register.
    Expired,
}

impl HandshakeState {
    /// Whether the adapter is active (registered and not expired).
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    /// Advances the state to Active on receiving an ack.
    #[must_use]
    pub fn accept_ack(self, ack: &RegistrationAck) -> Self {
        match self {
            Self::Pending { .. } => Self::Active {
                session_token: *ack.session_token(),
                expires_at: ack.expires_at(),
            },
            other @ (Self::Unregistered | Self::Active { .. } | Self::Expired) => other,
        }
    }

    /// Checks whether the session has expired; transitions to Expired if so.
    #[must_use]
    pub fn check_expiry(self, now: UnixMillis) -> Self {
        match self {
            Self::Active { expires_at, .. } if now.as_millis() >= expires_at.as_millis() => {
                Self::Expired
            }
            other @ (Self::Unregistered | Self::Pending { .. } | Self::Active { .. } | Self::Expired) => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_nonce() -> Sha256Digest {
        Sha256Digest::from_bytes([0xaa; 32])
    }

    fn test_token() -> Sha256Digest {
        Sha256Digest::from_bytes([0xbb; 32])
    }

    fn test_agent() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/agent/a1").expect("valid spiffe id")
    }

    #[test]
    fn registration_construction() {
        let reg = Registration::new(
            test_agent(),
            "0.1.0".to_string(),
            test_nonce(),
            UnixMillis(1_000_000),
        );
        assert!(reg.is_ok());
        let reg = reg.expect("valid");
        assert_eq!(reg.adapter_version(), "0.1.0");
    }

    #[test]
    fn empty_version_rejected() {
        let err = Registration::new(
            test_agent(),
            String::new(),
            test_nonce(),
            UnixMillis(1_000_000),
        )
        .unwrap_err();
        assert_eq!(err, HandshakeError::EmptyVersion);
    }

    #[test]
    fn ack_not_expired() {
        let ack = RegistrationAck::new(
            test_token(),
            "1.0.0".to_string(),
            UnixMillis(2_000_000),
        );
        assert!(!ack.is_expired(UnixMillis(1_000_000)));
    }

    #[test]
    fn ack_expired() {
        let ack = RegistrationAck::new(
            test_token(),
            "1.0.0".to_string(),
            UnixMillis(2_000_000),
        );
        assert!(ack.is_expired(UnixMillis(2_000_000)));
        assert!(ack.is_expired(UnixMillis(3_000_000)));
    }

    #[test]
    fn state_lifecycle() {
        let state = HandshakeState::Unregistered;
        assert!(!state.is_active());

        let reg = Registration::new(
            test_agent(),
            "0.1.0".to_string(),
            test_nonce(),
            UnixMillis(1_000_000),
        )
        .expect("valid");
        let state = HandshakeState::Pending { registration: reg };
        assert!(!state.is_active());

        let ack = RegistrationAck::new(
            test_token(),
            "1.0.0".to_string(),
            UnixMillis(2_000_000),
        );
        let state = state.accept_ack(&ack);
        assert!(state.is_active());

        let state = state.check_expiry(UnixMillis(1_500_000));
        assert!(state.is_active());

        let state = state.check_expiry(UnixMillis(2_000_000));
        assert!(!state.is_active());
        assert!(matches!(state, HandshakeState::Expired));
    }

    #[test]
    fn accept_ack_only_from_pending() {
        let ack = RegistrationAck::new(
            test_token(),
            "1.0.0".to_string(),
            UnixMillis(2_000_000),
        );

        let state = HandshakeState::Unregistered;
        let state = state.accept_ack(&ack);
        assert!(matches!(state, HandshakeState::Unregistered));

        let state = HandshakeState::Expired;
        let state = state.accept_ack(&ack);
        assert!(matches!(state, HandshakeState::Expired));
    }
}
