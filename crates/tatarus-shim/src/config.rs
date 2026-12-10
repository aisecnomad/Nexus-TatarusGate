//! Shim configuration validated at startup.

use serde::{Deserialize, Serialize};
use tatarus_core::SpiffeId;
use tatarus_sandbox::PropagationMode;

/// Validated shim configuration.
///
/// Built once at pod start from the sidecar injection. The shim refuses
/// to start if validation fails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShimConfig {
    /// SPIFFE identity of the pod this shim runs in.
    pod_identity: SpiffeId,
    /// How credentials reach the upstream: proxy injection, bearer swap,
    /// or native passthrough.
    propagation_mode: PropagationMode,
    /// Maximum concurrent calls. Under `ProxyShim` this must be 1.
    max_concurrent_calls: u32,
    /// Call deadline in milliseconds. The shim kills the call when this
    /// elapses, regardless of what the tool server does.
    deadline_ms: u64,
    /// Maximum outbound connections the pool may hold open.
    max_pool_connections: u32,
}

/// Configuration validation error.
#[derive(Debug, thiserror::Error)]
pub enum ShimConfigError {
    /// `ProxyShim` mode requires exactly one concurrent call.
    #[error("proxy_shim mode requires max_concurrent_calls = 1, got {0}")]
    ProxyShimConcurrency(u32),
    /// Deadline must be at least 1 second.
    #[error("deadline must be >= 1000 ms, got {0}")]
    DeadlineTooShort(u64),
    /// Pool must hold at least one connection.
    #[error("max_pool_connections must be >= 1, got {0}")]
    PoolTooSmall(u32),
}

impl ShimConfig {
    /// Creates a validated configuration.
    pub fn new(
        pod_identity: SpiffeId,
        propagation_mode: PropagationMode,
        max_concurrent_calls: u32,
        deadline_ms: u64,
        max_pool_connections: u32,
    ) -> Result<Self, ShimConfigError> {
        if propagation_mode == PropagationMode::ProxyShim && max_concurrent_calls != 1 {
            return Err(ShimConfigError::ProxyShimConcurrency(max_concurrent_calls));
        }
        if deadline_ms < 1000 {
            return Err(ShimConfigError::DeadlineTooShort(deadline_ms));
        }
        if max_pool_connections < 1 {
            return Err(ShimConfigError::PoolTooSmall(max_pool_connections));
        }
        Ok(Self {
            pod_identity,
            propagation_mode,
            max_concurrent_calls,
            deadline_ms,
            max_pool_connections,
        })
    }

    /// The pod's SPIFFE identity.
    #[must_use]
    pub fn pod_identity(&self) -> &SpiffeId {
        &self.pod_identity
    }

    /// The credential propagation mode.
    #[must_use]
    pub fn propagation_mode(&self) -> PropagationMode {
        self.propagation_mode
    }

    /// Maximum concurrent calls this pod accepts.
    #[must_use]
    pub fn max_concurrent_calls(&self) -> u32 {
        self.max_concurrent_calls
    }

    /// Call deadline in milliseconds.
    #[must_use]
    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    /// Maximum outbound connections in the pool.
    #[must_use]
    pub fn max_pool_connections(&self) -> u32 {
        self.max_pool_connections
    }
}

/// Default configuration for Release 1a.
pub const DEFAULT_CONFIG_VALUES: (u32, u64, u32) = (
    1,       // max_concurrent_calls (proxy_shim enforces 1)
    30_000,  // deadline_ms (30 seconds)
    8,       // max_pool_connections
);

#[cfg(test)]
mod tests {
    use super::*;

    fn pod_id() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/pod/tool-server-1").expect("valid SPIFFE ID")
    }

    #[test]
    fn default_proxy_shim_config_validates() {
        let (concurrent, deadline, pool) = DEFAULT_CONFIG_VALUES;
        let cfg = ShimConfig::new(
            pod_id(),
            PropagationMode::ProxyShim,
            concurrent,
            deadline,
            pool,
        );
        assert!(cfg.is_ok());
        let cfg = cfg.expect("validated");
        assert_eq!(cfg.max_concurrent_calls(), 1);
        assert_eq!(cfg.deadline_ms(), 30_000);
    }

    #[test]
    fn proxy_shim_rejects_concurrent_calls_above_one() {
        let result = ShimConfig::new(
            pod_id(),
            PropagationMode::ProxyShim,
            2,
            30_000,
            8,
        );
        assert!(matches!(result, Err(ShimConfigError::ProxyShimConcurrency(2))));
    }

    #[test]
    fn bearer_swap_allows_multiple_concurrent_calls() {
        let result = ShimConfig::new(
            pod_id(),
            PropagationMode::BearerSwap,
            4,
            30_000,
            8,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn deadline_below_one_second_is_refused() {
        let result = ShimConfig::new(
            pod_id(),
            PropagationMode::ProxyShim,
            1,
            999,
            8,
        );
        assert!(matches!(result, Err(ShimConfigError::DeadlineTooShort(999))));
    }

    #[test]
    fn zero_pool_connections_is_refused() {
        let result = ShimConfig::new(
            pod_id(),
            PropagationMode::ProxyShim,
            1,
            30_000,
            0,
        );
        assert!(matches!(result, Err(ShimConfigError::PoolTooSmall(0))));
    }
}
