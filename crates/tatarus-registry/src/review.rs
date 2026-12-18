//! Gradual review expiry (`MED-021..MED-027`, `RMP-051`).
//!
//! When an entry's review date approaches, its accountable owner is alerted at
//! 30, 14, 7 and 1 days prior (`MED-022`). When the review date passes:
//!
//! - A **temporary exception** (`MED-026`) or a **Trust Tier 3** entry
//!   (`MED-027`) is **quarantined immediately**: its tools are hidden and
//!   denied, and deployments/upgrades are blocked.
//! - An ordinary entry of Trust Tier 0, 1, or 2 (`MED-021`, `MED-023`) stays
//!   approved for existing traffic, while new deployments and upgrades are
//!   blocked.
//! - **Seven days after the review date** (`MED-024`), every tool of that
//!   entry whose effect is not [`Effect::ReadOnly`] requires human approval;
//!   read-only tools continue as before.
//!
//! Renewing a review date (`MED-025`) requires signatures from **two distinct
//! people**, one of whom is the entry's accountable `owner`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Effect, PersonId, TrustDomain, TrustTier, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{Role, StatementError, TrustRoots, verify_and_parse};

/// Distinct DSSE payload type for review renewals (`M-141-1`), separated from
/// [`crate::PAYLOAD_TYPE`] so full-registry and single-entry renewal statements
/// never share a cryptographic domain separator.
pub const REVIEW_RENEWAL_PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.review-renewal.v1+json";

/// Maximum review schedule horizon in days from generation/renewal time (`AG-AUD-007`).
pub const MAX_REVIEW_WINDOW_DAYS: u64 = 366;

/// Days before `review_due_at` at which the owner is alerted (`MED-022`).
pub const ALERT_MARKS_DAYS: [u64; 4] = [30, 14, 7, 1];

/// Days after `review_due_at` at which non-read-only tools require approval (`MED-024`).
pub const WRITE_APPROVAL_AFTER_DAYS: u64 = 7;

pub(crate) const SECS_PER_DAY: u64 = 24 * 60 * 60;

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Review schedule and accountability metadata attached to a Registry entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPolicy {
    /// The accountable human owner who receives pre-expiry alerts and must
    /// co-sign any review renewal (`MED-022`, `MED-025`).
    pub owner: PersonId,
    /// When the entry's review expires (`MED-021..MED-027`).
    pub review_due_at: UnixMillis,
    /// Temporary exceptions bypass gradual expiry and are quarantined
    /// immediately at `review_due_at` (`MED-026`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub temporary_exception: bool,
}

/// The active consequence of an entry's review schedule at a given instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStatus {
    /// Before `review_due_at`: approved with no expiry restrictions.
    Approved,
    /// On or after `review_due_at` (and before +7 days) for an ordinary Tier 0–2
    /// entry (or when an internal Tier 0–2 entry lacks a review schedule):
    /// existing calls continue, while new deployments and upgrades are blocked
    /// (`MED-021`, `MED-023`).
    DeploymentsBlocked,
    /// Seven or more days past `review_due_at` for an ordinary Tier 0–2 entry:
    /// deployments/upgrades are blocked and every non-read-only tool requires
    /// human approval (`MED-024`).
    ApprovalRequiredForWrites,
    /// Immediately on or after `review_due_at` for a temporary exception or a
    /// Trust Tier 3 entry, or when a Tier 3 / `remote_saas_mcp` entry omits its
    /// review schedule: quarantined, tools hidden and denied (`MED-026`,
    /// `MED-027`, `Grok-5`, `TG-AUD-101`).
    Quarantined,
}

impl ReviewStatus {
    /// Whether new deployments and upgrades of the entry are permitted (`MED-023`).
    #[must_use]
    pub const fn deployments_allowed(self) -> bool {
        matches!(self, Self::Approved)
    }

    /// Whether the entry's tools are hidden and denied (`MED-026`, `MED-027`).
    #[must_use]
    pub const fn tools_hidden(self) -> bool {
        matches!(self, Self::Quarantined)
    }

    /// Whether the entry's tools may still be invoked (not quarantined).
    #[must_use]
    pub const fn tools_allowed(self) -> bool {
        !self.tools_hidden()
    }

    /// Whether calling an **allowed** tool with `effect` requires human approval
    /// due to review expiry (`MED-024`).
    ///
    /// Callers MUST check [`Self::tools_hidden`] / [`Self::tools_allowed`] first:
    /// a [`Self::Quarantined`] entry's tools are denied outright and hidden, not
    /// eligible for approval.
    #[must_use]
    pub const fn tool_requires_approval(self, effect: Effect) -> bool {
        match self {
            Self::ApprovalRequiredForWrites => !matches!(effect, Effect::ReadOnly),
            Self::Approved | Self::DeploymentsBlocked | Self::Quarantined => false,
        }
    }
}

/// A pre-expiry alert addressed to an entry's accountable owner (`MED-022`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAlert {
    /// The entry's accountable owner.
    pub owner: PersonId,
    /// Which pre-expiry mark was reached (`30`, `14`, `7`, or `1`).
    pub days_before: u64,
    /// The upcoming review deadline.
    pub review_due_at: UnixMillis,
}

impl ReviewPolicy {
    /// Creates an ordinary review schedule (not a temporary exception).
    #[must_use]
    pub const fn new(owner: PersonId, review_due_at: UnixMillis) -> Self {
        Self {
            owner,
            review_due_at,
            temporary_exception: false,
        }
    }

    /// Marks the entry as a temporary exception that quarantines immediately on
    /// `review_due_at` (`MED-026`).
    #[must_use]
    pub const fn as_temporary_exception(mut self) -> Self {
        self.temporary_exception = true;
        self
    }

    /// Evaluates the gradual review expiry stage at `now` for an entry of
    /// `tier` (`MED-021`, `MED-023`, `MED-024`, `MED-026`, `MED-027`).
    #[must_use]
    pub fn evaluate(&self, tier: TrustTier, now: UnixMillis) -> ReviewStatus {
        if now < self.review_due_at {
            return ReviewStatus::Approved;
        }
        if self.temporary_exception || tier == TrustTier::UNTRUSTED {
            return ReviewStatus::Quarantined;
        }
        let write_approval_at = self.review_due_at.plus(Duration::from_secs(
            WRITE_APPROVAL_AFTER_DAYS.saturating_mul(SECS_PER_DAY),
        ));
        if now >= write_approval_at {
            ReviewStatus::ApprovalRequiredForWrites
        } else {
            ReviewStatus::DeploymentsBlocked
        }
    }

    /// Returns every pre-expiry alert mark in [`ALERT_MARKS_DAYS`] (`30`, `14`,
    /// `7`, `1` days before `review_due_at`) that has been reached at `now`
    /// while `now < review_due_at` (`MED-022`).
    #[must_use]
    pub fn alerts_due(&self, now: UnixMillis) -> Vec<ReviewAlert> {
        if now >= self.review_due_at {
            return Vec::new();
        }
        let mut due = Vec::new();
        for days in ALERT_MARKS_DAYS {
            let mark_at = self
                .review_due_at
                .minus(Duration::from_secs(days.saturating_mul(SECS_PER_DAY)));
            if now >= mark_at {
                due.push(ReviewAlert {
                    owner: self.owner.clone(),
                    days_before: days,
                    review_due_at: self.review_due_at,
                });
            }
        }
        due
    }
}

/// Signed payload renewing an entry's review date (`MED-025`, `M-141-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRenewalPayload {
    /// Trust domain of the Registry entry (`M-141-1`), preventing cross-domain replay.
    pub trust_domain: TrustDomain,
    /// Entry being renewed.
    pub entry_name: BackendName,
    /// Accountable owner of the entry.
    pub owner: PersonId,
    /// Previous review deadline being extended.
    pub previous_review_due_at: UnixMillis,
    /// New review deadline (must be strictly after both `previous_review_due_at`
    /// and `now`, and at most [`MAX_REVIEW_WINDOW_DAYS`] past `now`).
    pub new_review_due_at: UnixMillis,
}

/// Why a review renewal was refused (`MED-025`).
#[derive(Debug, thiserror::Error)]
pub enum ReviewRenewalError {
    /// Signature, role, threshold (< 2 distinct signers), or canonical JSON check failed.
    #[error("review renewal statement refused: {0}")]
    Statement(#[from] StatementError),
    /// The renewal's trust domain does not match `roots.trust_domain()` (`M-141-1`).
    #[error("review renewal trust domain does not match the pinned trust roots")]
    TrustDomainMismatch,
    /// The renewal names a different entry or owner or stale previous review date.
    #[error("review renewal does not match the entry or its current review schedule")]
    TargetMismatch,
    /// Neither of the signers is the entry's accountable owner (`MED-025`).
    #[error("review renewal must be signed by the entry owner and a second distinct person")]
    OwnerSignatureMissing,
    /// The new review date does not strictly advance past both the current date and `now`.
    #[error("new review date must be strictly after both the previous deadline and current time")]
    NonAdvancingDate,
    /// The new review date exceeds the maximum allowed review cadence window (`AG-AUD-007`).
    #[error("new review date exceeds maximum review window of {max_days} days")]
    WindowTooLong {
        /// Maximum allowed horizon in days.
        max_days: u64,
    },
}

/// Verifies a signed review renewal and returns the updated [`ReviewPolicy`]
/// (`MED-025`, `M-141-1`, `AG-AUD-007`).
///
/// Requires at least **two distinct people** holding [`Role::RegistryReviewer`]
/// in `roots` over [`REVIEW_RENEWAL_PAYLOAD_TYPE`], where **one signer is
/// `policy.owner`** and **at least one other signer is a different person**. A
/// renewal signed by the owner alone, or by two people neither of whom is the
/// owner, or for another trust domain, or extending beyond
/// [`MAX_REVIEW_WINDOW_DAYS`] from `now`, is refused.
///
/// # Errors
/// Returns [`ReviewRenewalError`] on signature/threshold failure, trust-domain
/// mismatch, entry/owner mismatch, missing owner co-signature, non-advancing
/// review date, or an excessive extension window.
pub fn verify_review_renewal(
    entry_name: &BackendName,
    policy: &ReviewPolicy,
    envelope: &Envelope,
    roots: &TrustRoots,
    now: UnixMillis,
) -> Result<ReviewPolicy, ReviewRenewalError> {
    let (payload, statement): (ReviewRenewalPayload, _) = verify_and_parse(
        envelope,
        roots,
        REVIEW_RENEWAL_PAYLOAD_TYPE,
        Role::RegistryReviewer,
        2,
        now,
    )?;

    if payload.trust_domain.as_str() != roots.trust_domain().as_str() {
        return Err(ReviewRenewalError::TrustDomainMismatch);
    }

    if &payload.entry_name != entry_name
        || !payload
            .owner
            .as_str()
            .eq_ignore_ascii_case(policy.owner.as_str())
        || payload.previous_review_due_at != policy.review_due_at
    {
        return Err(ReviewRenewalError::TargetMismatch);
    }

    let owner_signed = statement.signers().iter().any(|signer| {
        signer
            .subject
            .as_str()
            .eq_ignore_ascii_case(policy.owner.as_str())
    });
    let other_person_signed = statement.signers().iter().any(|signer| {
        !signer
            .subject
            .as_str()
            .eq_ignore_ascii_case(policy.owner.as_str())
    });
    if !owner_signed || !other_person_signed {
        return Err(ReviewRenewalError::OwnerSignatureMissing);
    }

    if payload.new_review_due_at <= policy.review_due_at || payload.new_review_due_at <= now {
        return Err(ReviewRenewalError::NonAdvancingDate);
    }

    let max_due_at = now.plus(Duration::from_secs(
        MAX_REVIEW_WINDOW_DAYS.saturating_mul(SECS_PER_DAY),
    ));
    if payload.new_review_due_at > max_due_at {
        return Err(ReviewRenewalError::WindowTooLong {
            max_days: MAX_REVIEW_WINDOW_DAYS,
        });
    }

    Ok(ReviewPolicy {
        owner: policy.owner.clone(),
        review_due_at: payload.new_review_due_at,
        temporary_exception: policy.temporary_exception,
    })
}
