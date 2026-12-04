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
