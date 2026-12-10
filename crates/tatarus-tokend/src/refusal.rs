//! What a caller is told when the Token Service does not mint.
//!
//! A refusal is a reason from the platform's fixed list, the stage that decided and a trace
//! identifier (ADR 0015). The detail of a [`MintError`] (a SPIFFE ID, a scope, a limit) is for the
//! operator and goes to the service's own log under the same trace identifier. It does not reach
//! the caller: an error that names which of two checks failed tells an attacker which to work
//! around.
//!
//! The match over [`MintError`] has no wildcard. A variant added to the service is then a compile
//! error here, and its reason is chosen by a person.

use tatarus_core::{Reason, Refusal, Stage, TraceId};
use tatarus_crypto::random::random_array;
use tatarus_token_service::MintError;

/// The reason and stage a [`MintError`] is reported as.
pub(crate) fn classify(error: &MintError) -> (Reason, Stage) {
    match error {
        MintError::UnauthorizedEdgeInitiator(_)
        | MintError::UnregisteredEntry(_)
        | MintError::NonAgenticCaller(_)
        | MintError::StateIsolationViolation { .. }
        | MintError::FederatedTenantMismatch { .. }
        | MintError::FederatedWorkloadUnsupported => (Reason::RouteForbidden, Stage::Admit),

        MintError::InvalidSubjectToken(_)
        | MintError::ConfusedDeputy { .. }
        | MintError::TokenAlreadyRenewed => (Reason::InvalidToken, Stage::VerifyTokens),

        MintError::UnauthorizedScopes { .. } => (Reason::InsufficientScope, Stage::Authorize),
        MintError::HopBudgetExhausted => (Reason::HopBudgetExhausted, Stage::Authorize),
        MintError::TreeExpiredOrExhausted | MintError::RenewalWindowExpired => {
            (Reason::TreeExpired, Stage::VerifyTokens)
        }
        MintError::TooManyReachableTargets(_) => (Reason::InvalidTarget, Stage::Authorize),
        MintError::HighAssuranceRequiresFreshPop | MintError::InvalidActorProof(_) => {
            (Reason::ProofRequired, Stage::Authenticate)
        }
        MintError::Revoked { .. } => (Reason::Revoked, Stage::VerifyTokens),

        MintError::OperationBoundTokenNotRenewable | MintError::FederationNotConfigured => {
            (Reason::UnsupportedOperation, Stage::Validate)
        }

        MintError::CoreMint(core) => (core.reason(), Stage::Dispatch),

        MintError::ConflictingIntent(_)
        | MintError::IntentOutsideCallWindow(_)
        | MintError::OperationAlreadyMinted(_) => (Reason::PolicyDenied, Stage::Dispatch),
        MintError::TooManyIntents(_) => (Reason::Overloaded, Stage::Dispatch),

        MintError::OperationRequired { .. }
        | MintError::ToolSelectorRequired(_)
        | MintError::RequestBytesRequired { .. }
        | MintError::RequestDigestMismatch(_)
        | MintError::InvalidParameter(_) => (Reason::MalformedRequest, Stage::Validate),
        MintError::Spend(_) => (Reason::InvalidArguments, Stage::Validate),

        MintError::ApprovalRequired(_) => (Reason::ApprovalRequired, Stage::Dispatch),
        MintError::ApprovalNotNamed(_) | MintError::ApprovalMismatch(_) => {
            (Reason::ApprovalVoid, Stage::Dispatch)
        }
        MintError::Approval(approval) => (approval.reason(), Stage::Dispatch),

        MintError::UnknownSessionIssuer(_)
        | MintError::SessionIdentityMismatch
        | MintError::SessionRequired
        | MintError::Federation(_) => (Reason::Unauthenticated, Stage::Authenticate),
        MintError::SessionRefused(_) => (Reason::TreeExpired, Stage::VerifyTokens),

        MintError::KeyManagement(_) | MintError::Random(_) => {
            (Reason::DependencyUnavailable, Stage::Dispatch)
        }
    }
}

/// A fresh trace identifier, or `None` when the random source fails. A refusal with no trace
/// identifier is still a refusal; the mint itself needs the same source and fails with it.
pub(crate) fn new_trace() -> Option<TraceId> {
    let bytes = random_array::<16>().ok()?;
    // The all-zero value is not a trace identifier.
    let value = u128::from_be_bytes(bytes).max(1);
    TraceId::parse(&format!("{value:032x}")).ok()
}

/// How a trace identifier is written in a log line.
pub(crate) fn trace_text(trace: &Option<TraceId>) -> &str {
    trace.as_ref().map_or("-", TraceId::as_str)
}

/// The refusal for `error`, under `trace`.
pub(crate) fn refusal_for(error: &MintError, trace: Option<TraceId>) -> Refusal {
    let (reason, stage) = classify(error);
    Refusal {
        trace_id: trace,
        ..Refusal::new(reason, stage)
    }
}

/// What decided a refusal, carried on its response so that the endpoint can log it in one place.
///
/// A response extension is not sent: the caller is told the [`Refusal`] and nothing here.
#[derive(Debug, Clone)]
pub(crate) struct Refused {
    pub(crate) reason: Reason,
    pub(crate) stage: Stage,
    pub(crate) trace: Option<TraceId>,
    /// The service's own account of the check that failed, for the refusal of a mint.
    pub(crate) detail: Option<String>,
}

/// The longest account of a failed check that is logged. No variant of [`MintError`] writes
/// text a caller chose, but the bound does not depend on that staying so.
const DETAIL_MAX: usize = 256;

/// `error` as the operator is told it, cut to [`DETAIL_MAX`] bytes.
pub(crate) fn detail_of(error: &MintError) -> String {
    let mut text = error.to_string();
    let end = text.floor_char_boundary(DETAIL_MAX);
    text.truncate(end);
    text
}
