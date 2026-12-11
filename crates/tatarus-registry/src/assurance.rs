//! Signed Registry facts for pre-mint assurance admission (#240, #241).
//!
//! This is a necessary admission gate, not proof that a backend performed a
//! commit-time check. The backend verifier and dispatch integration must enforce
//! the independent checks against the actual effect and current revocation state.

use tatarus_core::{PostKillExecution, UnixMillis};

use crate::backend::{AssuranceProfile, BackendEntry, RouteEntry, ToolEntry};
use crate::remote::RemoteSaasMcpEntry;

/// Reason an irreversible tool cannot be admitted on a signed route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssuranceDeny {
    /// No signed route was found.
    UnknownRoute,
    /// The route names no signed backend.
    UnknownBackend,
    /// The backend's review state has hidden all of its tools.
    QuarantinedBackend,
    /// The backend has no signed tool with this name.
    UnknownTool,
    /// Irreversible tools are prohibited on explicitly standard routes.
    StandardRoute,
    /// No independently reviewed backend commitment was recorded.
    MissingCommitment,
    /// The backend has not committed to checking the complete approval.
    ApprovalNotVerified,
    /// The backend has not committed to checking the approved version at commit.
    VersionNotChecked,
    /// The backend has not committed to consuming both operation and approval
    /// digest atomically with the effect.
    OperationOrApprovalNotRecorded,
    /// The backend release differs from the one that passed conformance.
    ReleaseNotProven,
    /// No current scheduled review and assurance re-proof is available.
    ReviewNotProven,
    /// No backend revocation check ordered with commit was reviewed.
    RevocationNotOrdered,
}

impl AssuranceDeny {
    /// Stable machine-readable reason for a migration report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownRoute => "unknown_route",
            Self::UnknownBackend => "unknown_backend",
            Self::QuarantinedBackend => "quarantined_backend",
            Self::UnknownTool => "unknown_tool",
            Self::StandardRoute => "standard_route_irreversible",
            Self::MissingCommitment => "missing_commitment",
            Self::ApprovalNotVerified => "approval_not_verified",
            Self::VersionNotChecked => "version_not_checked",
            Self::OperationOrApprovalNotRecorded => "operation_or_approval_not_recorded",
            Self::ReleaseNotProven => "release_not_proven",
            Self::ReviewNotProven => "review_not_proven",
            Self::RevocationNotOrdered => "revocation_not_ordered",
        }
    }
}

/// Fail-closed admission using only entries from a verified signed Registry.
/// Reversible tools can continue during the one-release-cycle migration, while
/// irreversible tools require the full set of current commitments now.
pub(crate) fn preflight(
    route: &RouteEntry,
    backend: &BackendEntry,
    tool: &ToolEntry,
    now: UnixMillis,
) -> Result<(), AssuranceDeny> {
    if tool.effect().is_write()
        && tool.post_kill_execution() == PostKillExecution::Unacceptable
        && !backend.revocation_check().is_ordered()
    {
        return Err(AssuranceDeny::RevocationNotOrdered);
    }
    if !tool.is_irreversible_at(backend, now) {
        return Ok(());
    }
    if route.assurance_profile() == AssuranceProfile::Standard {
        return Err(AssuranceDeny::StandardRoute);
    }
    let proof = backend
        .commit_authorization()
        .ok_or(AssuranceDeny::MissingCommitment)?;
    if !proof.verifies_approval {
        return Err(AssuranceDeny::ApprovalNotVerified);
    }
    if !proof.checks_version || !tool.backend_enforces_preview_digest {
        return Err(AssuranceDeny::VersionNotChecked);
    }
    if !proof.records_operation_and_approval {
        return Err(AssuranceDeny::OperationOrApprovalNotRecorded);
    }
    // An image digest without its repository cannot produce the digest-pinned
    // SPIRE workload registration for this release.
    if backend.image_repository.is_none()
        || backend.image_digest.as_ref() != Some(&proof.image_digest)
    {
        return Err(AssuranceDeny::ReleaseNotProven);
    }
    if backend.review.as_ref().map(|review| review.review_due_at) != Some(proof.review_due_at)
        || now >= proof.review_due_at
    {
        return Err(AssuranceDeny::ReviewNotProven);
    }
    if !backend.revocation_check().is_ordered() {
        return Err(AssuranceDeny::RevocationNotOrdered);
    }
    Ok(())
}

/// Remote SaaS servers cannot carry a reviewed local backend image and commit
/// verifier. They may still serve read-only or genuinely reversible tools.
pub(crate) fn preflight_remote(
    route: &RouteEntry,
    remote: &RemoteSaasMcpEntry,
    tool: &ToolEntry,
) -> Result<(), AssuranceDeny> {
    if tool.effect().is_write()
        && tool.post_kill_execution() == PostKillExecution::Unacceptable
        && !remote.revocation_check().is_ordered()
    {
        return Err(AssuranceDeny::RevocationNotOrdered);
    }
    if !tool.is_irreversible() {
        return Ok(());
    }
    if route.assurance_profile() == AssuranceProfile::Standard {
        return Err(AssuranceDeny::StandardRoute);
    }
    Err(AssuranceDeny::MissingCommitment)
}
