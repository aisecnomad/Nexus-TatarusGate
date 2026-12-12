//! Errors in drill preparation and reporting.

/// The longest group, rota, tenant or backend name accepted.
pub const MAX_NAME_BYTES: usize = 128;

/// Why a drill ticket, notice or report could not be prepared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DrillError {
    /// The subject is not a registered drill identity (`OPS-114`).
    #[error("the subject is not a registered drill identity")]
    NotADrillIdentity,
    /// The backend is not a registered sink backend (`OPS-114`).
    #[error("the backend is not a registered sink backend")]
    NotASinkBackend,
    /// A code disagreement is only visible to an approver in compare mode;
    /// the profile, the approver count or the requested mode floors the
    /// ticket to entry mode, where the desk itself refuses a wrong code.
    #[error("a code disagreement needs a ticket that stays in compare mode")]
    CodeDisagreementNeedsCompareMode,
    /// A rule identifier did not parse.
    #[error("the rule is not a valid rule identifier")]
    Rule,
    /// A name was empty or longer than [`MAX_NAME_BYTES`].
    #[error("{0} is empty or longer than the limit")]
    Name(&'static str),
    /// The approver count was not 1 or 2.
    #[error("approver count must be 1 or 2")]
    ApproverCount,
    /// The desk has already delivered the notice.
    #[error("the desk has already delivered this notice")]
    AlreadyNotified,
    /// The desk notice does not match this drill or its receipt.
    #[error("the desk notice does not match this drill")]
    NoticeMismatch,
    /// The configured override would leave the notice unchanged.
    #[error("the drill requires a visibly different notice")]
    NoDisagreement,
    /// The sample contains more than one outcome for a ticket.
    #[error("duplicate drill identifier")]
    DuplicateDrill,
    /// The outcome lacks its identifiers, contradicts the catalogue or has invalid times.
    #[error("inconsistent drill outcome")]
    InvalidOutcome,
    /// The threshold is outside the unit interval or lacks a decision date.
    #[error("invalid drill threshold")]
    InvalidThreshold,
}
