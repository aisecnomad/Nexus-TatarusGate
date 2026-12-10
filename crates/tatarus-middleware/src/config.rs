//! Adapter configuration.

use serde::{Deserialize, Serialize};

/// Assurance level of receipts from this enforcement point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AssuranceLevel {
    /// Boundary mode: cannot be bypassed by the agent (gateway,
    /// sidecar meeting three conditions).
    Boundary,
    /// Cooperative mode: runs in the agent's process, can be bypassed.
    /// Receipts are marked lower assurance.
    Cooperative,
}

/// Configuration for the middleware adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterConfig {
    /// The Unix socket path to the Engine.
    engine_socket: String,
    /// Whether the adapter is in boundary or cooperative mode.
    assurance: AssuranceLevel,
    /// Timeout for Engine calls, in milliseconds.
    engine_timeout_ms: u64,
    /// Whether to fail open (allow) or fail closed (deny) when the
    /// Engine is unreachable.
    fail_open: bool,
}

/// Errors from adapter configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdapterConfigError {
    /// Engine socket path is empty.
    #[error("engine socket path must not be empty")]
    EmptySocketPath,
    /// Timeout is too short (minimum 100ms).
    #[error("engine timeout must be >= 100ms, got {0}ms")]
    TimeoutTooShort(u64),
    /// Fail-open in boundary mode is not allowed.
    #[error("fail-open is not allowed in boundary assurance mode")]
    FailOpenInBoundary,
}

/// Minimum engine timeout in milliseconds.
pub const MIN_ENGINE_TIMEOUT_MS: u64 = 100;

impl AdapterConfig {
    /// Creates a validated adapter configuration.
    pub fn new(
        engine_socket: String,
        assurance: AssuranceLevel,
        engine_timeout_ms: u64,
        fail_open: bool,
    ) -> Result<Self, AdapterConfigError> {
        if engine_socket.is_empty() {
            return Err(AdapterConfigError::EmptySocketPath);
        }
        if engine_timeout_ms < MIN_ENGINE_TIMEOUT_MS {
            return Err(AdapterConfigError::TimeoutTooShort(engine_timeout_ms));
        }
        if fail_open && assurance == AssuranceLevel::Boundary {
            return Err(AdapterConfigError::FailOpenInBoundary);
        }
        Ok(Self {
            engine_socket,
            assurance,
            engine_timeout_ms,
            fail_open,
        })
    }

    /// The Engine socket path.
    #[must_use]
    pub fn engine_socket(&self) -> &str {
        &self.engine_socket
    }

    /// The assurance level.
    #[must_use]
    pub fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }

    /// Whether the adapter fails open.
    #[must_use]
    pub fn fail_open(&self) -> bool {
        self.fail_open
    }

    /// Engine call timeout.
    #[must_use]
    pub fn engine_timeout_ms(&self) -> u64 {
        self.engine_timeout_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooperative_config_validates() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            5000,
            true,
        );
        assert!(cfg.is_ok());
        let cfg = cfg.expect("valid");
        assert_eq!(cfg.assurance(), AssuranceLevel::Cooperative);
        assert!(cfg.fail_open());
    }

    #[test]
    fn boundary_config_validates() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Boundary,
            5000,
            false,
        );
        assert!(cfg.is_ok());
    }

    #[test]
    fn fail_open_in_boundary_is_rejected() {
        let err = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Boundary,
            5000,
            true,
        )
        .unwrap_err();
        assert_eq!(err, AdapterConfigError::FailOpenInBoundary);
    }

    #[test]
    fn empty_socket_is_rejected() {
        let err = AdapterConfig::new(
            String::new(),
            AssuranceLevel::Cooperative,
            5000,
            false,
        )
        .unwrap_err();
        assert_eq!(err, AdapterConfigError::EmptySocketPath);
    }

    #[test]
    fn short_timeout_is_rejected() {
        let err = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            99,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterConfigError::TimeoutTooShort(99)));
    }

    // --- Adversarial tests ---

    #[test]
    fn zero_timeout_is_rejected() {
        let err = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            0,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterConfigError::TimeoutTooShort(0)));
    }

    #[test]
    fn boundary_fail_closed_is_accepted() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Boundary,
            100,
            false,
        );
        assert!(cfg.is_ok());
        assert!(!cfg.expect("valid").fail_open());
    }

    #[test]
    fn cooperative_fail_open_is_accepted() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            100,
            true,
        );
        assert!(cfg.is_ok());
        assert!(cfg.expect("valid").fail_open());
    }

    #[test]
    fn cooperative_fail_closed_is_accepted() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            100,
            false,
        );
        assert!(cfg.is_ok());
    }

    #[test]
    fn boundary_fail_open_always_rejected() {
        let err = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Boundary,
            5000,
            true,
        )
        .unwrap_err();
        assert_eq!(err, AdapterConfigError::FailOpenInBoundary);
    }

    #[test]
    fn exact_min_timeout_is_accepted() {
        let cfg = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            MIN_ENGINE_TIMEOUT_MS,
            false,
        );
        assert!(cfg.is_ok());
        assert_eq!(cfg.expect("valid").engine_timeout_ms(), MIN_ENGINE_TIMEOUT_MS);
    }

    #[test]
    fn one_below_min_timeout_is_rejected() {
        let err = AdapterConfig::new(
            "/var/run/engine.sock".to_string(),
            AssuranceLevel::Cooperative,
            MIN_ENGINE_TIMEOUT_MS - 1,
            false,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterConfigError::TimeoutTooShort(_)));
    }
}
