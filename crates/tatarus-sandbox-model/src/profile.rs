//! Sandbox profiles: the configuration that governs how a tool server's pod
//! is provisioned and constrained.
//!
//! A profile selects the runtime class, sets resource quotas, and determines
//! the per-call deadline. The gateway consults the profile at admission (gate
//! 3) and the sandbox controller uses it to generate pod specifications.

use serde::{Deserialize, Serialize};

/// The isolation runtime for a sandbox pod (SBX-007 through SBX-013).
///
/// Third-party code runs under Kata (a microVM). First-party code runs
/// under gVisor (a user-space kernel). The fallback profile uses gVisor
/// with additional kernel restrictions on dedicated nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeClass {
    /// Kata Containers microVM — for third-party and untrusted code (SBX-008).
    Kata,
    /// gVisor user-space kernel — for first-party code (SBX-009).
    Gvisor,
    /// gVisor with user namespaces, AppArmor and seccomp on tainted nodes (SBX-011).
    GvisorFallback,
}

/// How the call handle reaches the upstream origin (SBX-068 through SBX-073).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropagationMode {
    /// A shim in the pod presents the handle in `Proxy-Authorization` (SBX-069).
    #[default]
    ProxyShim,
    /// The server receives the handle and swaps it for the upstream credential (SBX-070).
    BearerSwap,
    /// The server holds the upstream credential natively (SBX-071).
    Native,
}

/// The classification that drives runtime-class selection (SBX-Q5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeOrigin {
    /// Code from the same trust domain — the platform operator or its agents.
    FirstParty,
    /// Code from a registered but external publisher.
    ThirdParty,
    /// Code whose origin is unknown or unverifiable.
    Untrusted,
}

/// Resource quotas for a sandbox pod (SBX-019).
///
/// Every field is a hard limit. Setting any to zero is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceQuota {
    /// CPU limit in millicores (e.g. 1000 = 1 vCPU).
    pub cpu_millis: u32,
    /// Memory limit in mebibytes.
    pub memory_mib: u32,
    /// Maximum number of processes (PIDs).
    pub max_pids: u32,
}

/// A complete sandbox profile for one tool server.
///
/// The profile is stored in the Registry entry and loaded at admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    /// The isolation runtime (SBX-007).
    pub runtime_class: RuntimeClass,
    /// How the call handle is propagated to the upstream (SBX-068).
    #[serde(default)]
    pub propagation: PropagationMode,
    /// Per-call deadline in milliseconds (SBX-020: default 30 000 ms).
    pub deadline_ms: u64,
    /// Resource quotas (SBX-019).
    pub quota: ResourceQuota,
    /// Whether the sandbox image must have a Sigstore signature (SBX-027).
    pub require_sigstore_signature: bool,
    /// Whether the sandbox image must have verified build provenance (SBX-028).
    pub require_build_provenance: bool,
}

/// Why a profile was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// Signature and build provenance checks are mandatory for every sandbox.
    #[error("sandbox image verification cannot be disabled")]
    UnverifiedImage,
    /// A deadline of zero would prevent any work.
    #[error("deadline_ms must be >= 1, got {0}")]
    ZeroDeadline(u64),
    /// A CPU quota of zero would prevent scheduling.
    #[error("cpu_millis must be >= 1, got {0}")]
    ZeroCpu(u32),
    /// A memory quota of zero would prevent scheduling.
    #[error("memory_mib must be >= 1, got {0}")]
    ZeroMemory(u32),
    /// A PID limit of zero would prevent any process.
    #[error("max_pids must be >= 1, got {0}")]
    ZeroPids(u32),
}

impl SandboxProfile {
    /// Validates a profile. Every quota must be at least 1.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if !self.require_sigstore_signature || !self.require_build_provenance {
            return Err(ProfileError::UnverifiedImage);
        }
        if self.deadline_ms < 1 {
            return Err(ProfileError::ZeroDeadline(self.deadline_ms));
        }
        if self.quota.cpu_millis < 1 {
            return Err(ProfileError::ZeroCpu(self.quota.cpu_millis));
        }
        if self.quota.memory_mib < 1 {
            return Err(ProfileError::ZeroMemory(self.quota.memory_mib));
        }
        if self.quota.max_pids < 1 {
            return Err(ProfileError::ZeroPids(self.quota.max_pids));
        }
        Ok(())
    }
}

/// Selects the runtime class for a given code origin (SBX-008, SBX-009, SBX-013).
///
/// - First-party code → gVisor.
/// - Third-party code → Kata.
/// - Untrusted code → Kata (always; never falls back to gVisor).
#[must_use]
pub fn select_runtime_class(origin: CodeOrigin) -> RuntimeClass {
    match origin {
        CodeOrigin::FirstParty => RuntimeClass::Gvisor,
        CodeOrigin::ThirdParty | CodeOrigin::Untrusted => RuntimeClass::Kata,
    }
}

/// The default sandbox profile for Release 1a.
///
/// Conservative: 30 s deadline, 500m CPU, 256 MiB memory, 64 PIDs,
/// proxy_shim propagation, Sigstore and provenance both required.
pub const DEFAULT_PROFILE: SandboxProfile = SandboxProfile {
    runtime_class: RuntimeClass::Kata,
    propagation: PropagationMode::ProxyShim,
    deadline_ms: 30_000,
    quota: ResourceQuota {
        cpu_millis: 500,
        memory_mib: 256,
        max_pids: 64,
    },
    require_sigstore_signature: true,
    require_build_provenance: true,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_profile_validates() {
        DEFAULT_PROFILE.validate().unwrap();
    }

    #[test]
    fn zero_quotas_are_refused() {
        let mut p = DEFAULT_PROFILE;
        p.deadline_ms = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroDeadline(0))));
        p = DEFAULT_PROFILE;
        p.quota.cpu_millis = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroCpu(0))));
        p = DEFAULT_PROFILE;
        p.quota.memory_mib = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroMemory(0))));
        p = DEFAULT_PROFILE;
        p.quota.max_pids = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroPids(0))));
    }

    #[test]
    fn runtime_class_selection() {
        assert_eq!(
            select_runtime_class(CodeOrigin::FirstParty),
            RuntimeClass::Gvisor
        );
        assert_eq!(
            select_runtime_class(CodeOrigin::ThirdParty),
            RuntimeClass::Kata
        );
        assert_eq!(
            select_runtime_class(CodeOrigin::Untrusted),
            RuntimeClass::Kata
        );
    }

    #[test]
    fn propagation_defaults_to_proxy_shim() {
        assert_eq!(PropagationMode::default(), PropagationMode::ProxyShim);
    }
}
