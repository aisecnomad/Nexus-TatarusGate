//! Enforcement modes and what a record written in each is worth.

use serde::{Deserialize, Serialize};

/// Where an enforcement point sits relative to the agent it governs.
///
/// Every mode runs the same decision engine, but only a gateway and a boundary
/// sidecar are boundaries: the agent cannot route around them. Middleware, a
/// tool hook and a cooperative sidecar share the agent's process or pod and
/// can be removed by code the agent controls, so they advise and record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// On the network: at the edge, between services and at egress.
    Gateway,
    /// A sidecar with its own identity and OS user, in a pod that can reach
    /// nothing useful except through it.
    BoundarySidecar,
    /// Any other sidecar. Counts as middleware for high-impact targets.
    CooperativeSidecar,
    /// A plug-in inside the agent's own process.
    Middleware,
    /// A coding agent's pre-tool and post-tool hooks.
    ToolHook,
}

impl EnforcementMode {
    /// Whether the agent can bypass this mode.
    #[must_use]
    pub const fn is_boundary(self) -> bool {
        matches!(self, Self::Gateway | Self::BoundarySidecar)
    }

    /// The assurance of a receipt written in this mode.
    #[must_use]
    pub const fn assurance(self) -> Assurance {
        if self.is_boundary() {
            Assurance::Boundary
        } else {
            Assurance::LowerAssurance
        }
    }

    /// The name used in receipts and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gateway => "gateway",
            Self::BoundarySidecar => "boundary_sidecar",
            Self::CooperativeSidecar => "cooperative_sidecar",
            Self::Middleware => "middleware",
            Self::ToolHook => "tool_hook",
        }
    }
}

/// How much a record can be relied on, given who could have interfered with
/// the process that wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    /// Written by an enforcement point the agent cannot bypass or control.
    Boundary,
    /// Written by a process the agent can control. The record says so.
    LowerAssurance,
}

/// The assurance level of a route or tool registration, controlling what
/// additional evidence the backend requires before committing an effect.
///
/// The highest level (`BackendVerified`) requires the backend to independently
/// verify both the sender-bound token and transaction authorization, check the
/// approved resource version, and record the operation atomically with the
/// effect. Irreversible operations under this level are refused when the
/// backend cannot enforce commit-time checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    /// Standard assurance: the gateway enforces the token and the backend
    /// trusts the gateway's decision. Suitable for read-only or reversible
    /// operations.
    Standard,
    /// High assurance: the gateway requires proof of possession and the
    /// Token Service keeps the mint open until the outcome is reported.
    /// The current `high_assurance: bool` maps to this level.
    High,
    /// Highest assurance: the backend independently verifies authorization
    /// (not just the token) and checks the approved resource version at
    /// commit time. Required for irreversible operations under the highest
    /// assurance profile.
    BackendVerified,
}

impl AssuranceLevel {
    /// Whether this level requires the backend to perform independent
    /// authorization verification beyond trusting the gateway's token.
    #[must_use]
    pub const fn requires_backend_verification(self) -> bool {
        matches!(self, Self::BackendVerified)
    }

    /// Whether this level requires proof of possession (PoP) from the actor.
    #[must_use]
    pub const fn requires_pop(self) -> bool {
        matches!(self, Self::High | Self::BackendVerified)
    }
}

impl Default for AssuranceLevel {
    fn default() -> Self {
        Self::Standard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_gateway_and_boundary_sidecar_are_boundaries() {
        use EnforcementMode::{BoundarySidecar, CooperativeSidecar, Gateway, Middleware, ToolHook};
        for mode in [Gateway, BoundarySidecar] {
            assert!(mode.is_boundary());
            assert_eq!(mode.assurance(), Assurance::Boundary);
        }
        for mode in [CooperativeSidecar, Middleware, ToolHook] {
            assert!(!mode.is_boundary());
            assert_eq!(mode.assurance(), Assurance::LowerAssurance);
        }
    }
}
