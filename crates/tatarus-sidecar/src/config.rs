//! Sidecar configuration.

use serde::{Deserialize, Serialize};

/// Default listen port for the sidecar proxy.
pub const SIDECAR_DEFAULT_LISTEN_PORT: u16 = 15_001;

/// Configuration for the boundary sidecar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarConfig {
    /// The port the sidecar listens on for intercepted traffic.
    listen_port: u16,
    /// The Engine's Unix socket path.
    engine_socket: String,
    /// The sidecar's own SPIFFE ID.
    sidecar_identity: String,
    /// Whether the sidecar holds the only credentials to external
    /// services (boundary condition 3).
    exclusive_credentials: bool,
}

/// Errors from sidecar configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SidecarConfigError {
    /// Engine socket path is empty.
    #[error("engine socket path must not be empty")]
    EmptySocketPath,
    /// Sidecar identity is empty.
    #[error("sidecar identity must not be empty")]
    EmptyIdentity,
    /// Listen port is 0.
    #[error("listen port must not be 0")]
    ZeroPort,
}

impl SidecarConfig {
    /// Creates a validated sidecar configuration.
    pub fn new(
        listen_port: u16,
        engine_socket: String,
        sidecar_identity: String,
        exclusive_credentials: bool,
    ) -> Result<Self, SidecarConfigError> {
        if listen_port == 0 {
            return Err(SidecarConfigError::ZeroPort);
        }
        if engine_socket.is_empty() {
            return Err(SidecarConfigError::EmptySocketPath);
        }
        if sidecar_identity.is_empty() {
            return Err(SidecarConfigError::EmptyIdentity);
        }
        Ok(Self {
            listen_port,
            engine_socket,
            sidecar_identity,
            exclusive_credentials,
        })
    }

    /// The listen port.
    #[must_use]
    pub fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// The Engine socket path.
    #[must_use]
    pub fn engine_socket(&self) -> &str {
        &self.engine_socket
    }

    /// The sidecar's identity.
    #[must_use]
    pub fn sidecar_identity(&self) -> &str {
        &self.sidecar_identity
    }

    /// Whether the sidecar holds exclusive credentials.
    #[must_use]
    pub fn exclusive_credentials(&self) -> bool {
        self.exclusive_credentials
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_config() {
        let cfg = SidecarConfig::new(
            SIDECAR_DEFAULT_LISTEN_PORT,
            "/var/run/engine.sock".to_string(),
            "spiffe://prod.example/ns/sidecar/sa/default".to_string(),
            true,
        );
        assert!(cfg.is_ok());
        assert_eq!(cfg.expect("valid").listen_port(), SIDECAR_DEFAULT_LISTEN_PORT);
    }

    #[test]
    fn zero_port_is_rejected() {
        let err = SidecarConfig::new(
            0,
            "/var/run/engine.sock".to_string(),
            "id".to_string(),
            true,
        )
        .unwrap_err();
        assert_eq!(err, SidecarConfigError::ZeroPort);
    }

    #[test]
    fn empty_socket_is_rejected() {
        let err = SidecarConfig::new(
            15001,
            String::new(),
            "id".to_string(),
            true,
        )
        .unwrap_err();
        assert_eq!(err, SidecarConfigError::EmptySocketPath);
    }

    #[test]
    fn empty_identity_is_rejected() {
        let err = SidecarConfig::new(
            15001,
            "/var/run/engine.sock".to_string(),
            String::new(),
            true,
        )
        .unwrap_err();
        assert_eq!(err, SidecarConfigError::EmptyIdentity);
    }
}
