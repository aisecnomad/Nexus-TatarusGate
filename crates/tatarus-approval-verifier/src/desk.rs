//! The port between the signing page and whoever holds the tickets.

use std::future::Future;
use std::pin::Pin;

use http::StatusCode;
use tatarus_approval::{ApprovalError, AssertionError};
use tatarus_core::{RuleId, TicketId};

use crate::wire::{AssertionOutcome, AssertionSubmission, Decision, IssuedChallenge, PageModel};

/// A boxed future, as the desk port returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the signing page needs from the holder of the tickets, and nothing
/// more (`APR-011`, `APR-012`).
///
/// The page reads a ticket, asks for a challenge for one rule and hands over
/// an assertion. It cannot register a ticket, change what a ticket says or
/// mint a challenge: the desk does those, and this trait has no method for
/// them.
pub trait TicketDesk: Send + Sync {
    /// The ticket as the page shows it.
    fn page(&self, ticket: &TicketId) -> BoxFuture<'_, Result<PageModel, DeskError>>;

    /// A fresh challenge for `rule` on `ticket`, to sign for `decision`.
    fn challenge(
        &self,
        ticket: &TicketId,
        rule: &RuleId,
        decision: Decision,
    ) -> BoxFuture<'_, Result<IssuedChallenge, DeskError>>;

    /// Hands over an assertion with the approver's decision.
    fn submit(
        &self,
        ticket: &TicketId,
        submission: AssertionSubmission,
    ) -> BoxFuture<'_, Result<AssertionOutcome, DeskError>>;
}

/// Why the desk did not do what the page asked.
///
/// Each variant maps to one HTTP status and one short code; the page never
/// sees more than that.
#[derive(Debug, thiserror::Error)]
pub enum DeskError {
    /// No ticket has that identifier, or it was dropped.
    #[error("no ticket has that identifier")]
    UnknownTicket,
    /// The submission could not be read.
    #[error("the submission is malformed: {0}")]
    Malformed(&'static str),
    /// The assertion did not verify.
    #[error("the assertion was refused: {0}")]
    Assertion(AssertionError),
    /// The ticket refused the step.
    #[error("the ticket refused the step: {0}")]
    Ticket(ApprovalError),
    /// Too many assertions were refused on this ticket; it is void.
    #[error("too many refused assertions; the ticket is void")]
    Exhausted,
    /// The ticket requires the browser's own payment confirmation and the
    /// page offered a plain assertion (`APR-077`).
    #[error("the ticket requires the browser's payment confirmation")]
    PaymentConfirmationRequired,
    /// A remote desk refused with this status and code.
    #[error("the desk answered {status}: {code}")]
    Remote {
        /// The HTTP status the desk answered.
        status: u16,
        /// The error code it gave.
        code: String,
    },
    /// The desk could not be reached or did not answer in time.
    #[error("the desk is unavailable")]
    Unavailable,
}

impl DeskError {
    /// The HTTP status this refusal is reported with.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::UnknownTicket => StatusCode::NOT_FOUND,
            Self::Malformed(_) => StatusCode::BAD_REQUEST,
            Self::Assertion(_) => StatusCode::FORBIDDEN,
            Self::Ticket(error) => match error {
                ApprovalError::NotPending
                | ApprovalError::Expired
                | ApprovalError::Denied
                | ApprovalError::AlreadyRedeemed
                | ApprovalError::Void(_)
                | ApprovalError::NotApproved => StatusCode::CONFLICT,
                ApprovalError::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
                ApprovalError::ChallengeInvalid
                | ApprovalError::UnknownHoldingRule
                | ApprovalError::NotEligible(_)
                | ApprovalError::DuplicateApproverForRule
                | ApprovalError::DuplicateApproverAcrossRules
                | ApprovalError::EntryCodeInvalid
                | ApprovalError::DigestMismatch
                | ApprovalError::CallerMismatch
                | ApprovalError::WorkloadCannotSelfApprove
                | ApprovalError::UnknownActorInChain
                | ApprovalError::ApproverUnavailable => StatusCode::FORBIDDEN,
                ApprovalError::Crypto => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::FORBIDDEN,
            },
            Self::Exhausted => StatusCode::TOO_MANY_REQUESTS,
            Self::PaymentConfirmationRequired => StatusCode::FORBIDDEN,
            Self::Remote { status, .. } => {
                StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY)
            }
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The short code the page is given. It names the kind of refusal and
    /// nothing about why, so that a page cannot be used to probe the desk.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::UnknownTicket => "unknown_ticket",
            Self::Malformed(_) => "malformed",
            Self::Assertion(_) => "assertion_refused",
            Self::Ticket(error) => match error {
                ApprovalError::NotPending
                | ApprovalError::Expired
                | ApprovalError::Denied
                | ApprovalError::AlreadyRedeemed
                | ApprovalError::Void(_) => "ticket_closed",
                ApprovalError::ChallengeInvalid => "challenge_invalid",
                ApprovalError::EntryCodeInvalid => "entry_code_invalid",
                ApprovalError::NotEligible(_)
                | ApprovalError::DuplicateApproverForRule
                | ApprovalError::DuplicateApproverAcrossRules => "approver_not_eligible",
                ApprovalError::Crypto => "unavailable",
                ApprovalError::Invalid(_)
                | ApprovalError::WorkloadCannotSelfApprove
                | ApprovalError::UnknownActorInChain
                | ApprovalError::ApproverUnavailable
                | ApprovalError::NotApproved
                | ApprovalError::DigestMismatch
                | ApprovalError::CallerMismatch
                | ApprovalError::UnknownHoldingRule => "ticket_refused",
                _ => "ticket_refused",
            },
            Self::Exhausted => "exhausted",
            Self::PaymentConfirmationRequired => "payment_confirmation_required",
            Self::Remote { code, .. } => code.as_str(),
            Self::Unavailable => "unavailable",
        }
    }
}
