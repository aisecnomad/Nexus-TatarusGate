//! Why a call did not run, in the words a caller is allowed to see.
//!
//! A caller gets a reason from the short fixed list in [`Reason`], the stage
//! that produced it and a trace ID. It never gets policy text, a rule body or
//! an internal error message: those stay in the receipt. Keeping the list
//! closed also keeps refusals from becoming an oracle for an attacker who is
//! probing a policy.
//!
//! The list encodes one rule that the whole product depends on: **a refusal
//! and an outage look different.** A dependency that is down or late is an
//! [`ReasonKind::Outage`] and is reported as 503 with `Retry-After`. A policy
//! decision is a [`ReasonKind::Refusal`] and is never reported as 503. A
//! client retries the first and does not retry the second, so swapping them
//! would either hammer a policy with retries or turn an outage into a silent
//! denial.

use std::fmt;

use serde::{Deserialize, Serialize};

/// JSON-RPC application error code for a policy or inspection refusal, a
/// pending group approval and an unknown outcome.
///
/// The value is `-31080`, in the application block `-31099..=-31000`. The
/// architecture specification names `-32080`, but JSON-RPC 2.0 reserves
/// `-32768..=-32000` for its own errors, and MCP revision 2026-07-28 reserves
/// `-32099..=-32020`, inside that range, for the protocol and forbids an
/// implementation to define a code there (spec issue S4, open question C-3).
/// The block lies wholly outside the range JSON-RPC 2.0 reserves and keeps
/// the specification's numbering in the last two digits, `80` for a refusal,
/// so a reader of the specification still finds the code. It also stays
/// clear of `-32001`, which A2A uses for a task that is not found and legacy
/// MCP servers use for session expiry, and of `-32042`, which MCP 2025-11-25
/// uses for URL elicitation.
///
/// Every path that answers inside JSON-RPC gives this value for a policy or
/// inspection refusal, because every path reads one table,
/// [`Reason::jsonrpc_code`]: the MCP adapter (`tatarus_mcp::gateway_code`
/// returns it unchanged, and `tatarus_mcp::GATEWAY_REFUSAL_CODE` is this
/// constant), the Envoy immediate response and the approval ticket's
/// group-pending reply. The specification's `-32080` is emitted by nothing.
/// The move is recorded in the amendment to ADR 0013 and in deviation D14.
/// A client reads `error.data.reason`, not the code.
pub const JSONRPC_REFUSAL: i32 = -31080;

/// JSON-RPC error code for a request whose HTTP header disagrees with the body
/// it mirrors, such as an `Mcp-Method` header that names another method.
pub const JSONRPC_HEADER_BODY_MISMATCH: i32 = -32020;

/// JSON-RPC error code that MCP revision 2025-11-25 defines for "URL
/// elicitation required". Used as the pause signal when the user in `sub` may
/// approve a held call themselves.
pub const JSONRPC_URL_ELICITATION_REQUIRED: i32 = -32042;

/// The stage of the request lifecycle that produced a result. Gates 1 to 3 run
/// in the enforcement point and gates 4 to 8 in the Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Gate 1: terminate TLS, bind the peer identity, strip identity headers.
    Authenticate,
    /// Gate 2: verify the token and look the caller up in the revocation set.
    VerifyTokens,
    /// Gate 3: bulkheads, rate limits, budget reservation, route rules.
    Admit,
    /// Gate 4: limits, canonical form, schema, pins, header and body agreement.
    Validate,
    /// Gate 5: platform floor, team policy, taint and argument rules.
    Authorize,
    /// Gate 6: data zones, spotlighting and content inspection.
    InspectRequest,
    /// Gate 7: preview, approval, dispatch intent, mint and forward.
    Dispatch,
    /// Gate 8: validate the response, raise taint, record the outcome.
    InspectAndRecord,
}

impl Stage {
    /// The gate number, 1 to 8.
    #[must_use]
    pub const fn gate(self) -> u8 {
        match self {
            Self::Authenticate => 1,
            Self::VerifyTokens => 2,
            Self::Admit => 3,
            Self::Validate => 4,
            Self::Authorize => 5,
            Self::InspectRequest => 6,
            Self::Dispatch => 7,
            Self::InspectAndRecord => 8,
        }
    }

    /// The name a caller sees: `gate1` to `gate8`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authenticate => "gate1",
            Self::VerifyTokens => "gate2",
            Self::Admit => "gate3",
            Self::Validate => "gate4",
            Self::Authorize => "gate5",
            Self::InspectRequest => "gate6",
            Self::Dispatch => "gate7",
            Self::InspectAndRecord => "gate8",
        }
    }
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a caller should do about a [`Reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonKind {
    /// A decision. Retrying the same request will get the same answer.
    Refusal,
    /// A limit was reached. Retry after the interval the response names.
    Throttled,
    /// A dependency is down, late or stale. Retry after the interval the
    /// response names. Never used for a decision.
    Outage,
    /// The call is held for a person. Retry with the approval ticket.
    Pending,
    /// A state-changing call was sent and its outcome could not be
    /// established. Do not retry: resolve the named operation first.
    OutcomeUnknown,
}

/// The closed list of reasons a caller can be given.
///
/// Adding a variant is an interface change: callers match on the text, and
/// the list is part of the published reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Reason {
    // ---- Gate 1 and gate 2: who is calling -------------------------------
    /// No acceptable peer identity or user sign-in.
    Unauthenticated,
    /// The token is missing, malformed, expired, for another audience, bound
    /// to another key, of the wrong type or signed with an unaccepted key or
    /// algorithm. The cases are deliberately not told apart.
    InvalidToken,
    /// The delegation tree, workload, pod instance, user, tool, backend or
    /// tenant is on the revocation list.
    Revoked,
    /// The route needs a proof of possession bound to this request and none,
    /// or an unusable one, was presented.
    ProofRequired,
    /// The delegation tree has reached the end of its life or of the user's
    /// session.
    TreeExpired,

    // ---- Gate 3: admission ------------------------------------------------
    /// Over a rate limit.
    RateLimited,
    /// The delegation tree has made all the calls it may make.
    CallBudgetExhausted,
    /// Over a spend or usage budget.
    BudgetExhausted,
    /// Shed under load.
    Overloaded,
    /// The route's own rules do not admit this caller.
    RouteForbidden,

    // ---- Gate 4: the request itself ---------------------------------------
    /// Not well-formed: invalid JSON, a duplicate key, nesting too deep, a
    /// number outside the interoperable range, or not a valid protocol message.
    MalformedRequest,
    /// A header names something else than the body it mirrors.
    HeaderBodyMismatch,
    /// Over the route's size limit.
    TooLarge,
    /// The arguments do not match the tool's pinned schema, or a value could
    /// not be converted to its exact type.
    InvalidArguments,
    /// The tool is not registered for this caller, or its live definition no
    /// longer matches the approved one.
    ToolUnavailable,
    /// The protocol operation or revision is not mediated on this route.
    UnsupportedOperation,

    // ---- Gate 5: authorisation --------------------------------------------
    /// A rule forbids the call, or no rule permits it.
    PolicyDenied,
    /// The decision could not be computed. An error is a deny.
    PolicyError,
    /// The token lacks a scope the call needs.
    InsufficientScope,
    /// The target is not one this delegation tree may reach.
    InvalidTarget,
    /// The delegation tree may not delegate to another agent.
    HopBudgetExhausted,
    /// The delegation tree is suspended after repeated denials.
    TreeSuspended,
    /// The deployment's key custody is an evaluation key store, and the call
    /// is high-impact.
    EvaluationKeyCustody,

    // ---- Gate 6: inspection -----------------------------------------------
    /// Content inspection blocked the request.
    InspectionBlocked,

    // ---- Gate 7: approval and dispatch ------------------------------------
    /// The call is held until the user in `sub` approves it.
    ApprovalRequired,
    /// The call is held until a member of a named group approves it.
    ApprovalPendingGroup,
    /// An approver rejected the call.
    ApprovalDenied,
    /// The approval ticket expired before it was satisfied.
    ApprovalExpired,
    /// The approval no longer matches the request: the preview changed, the
    /// ticket belongs to another caller, or it was already used.
    ApprovalVoid,
    /// Nobody who may approve this call is on duty.
    ApproverUnavailable,
    /// The requester has asked for too many approvals.
    ApprovalLimit,
    /// The approver group's queue is full.
    ApprovalCapacity,
    /// A trust service missed its deadline or is down.
    DependencyUnavailable,
    /// The record that must exist before the call runs could not be written.
    RecordUnavailable,
    /// The node's revocation freshness timestamp is too old for this call.
    StaleFreshness,
    /// The node still runs an older policy bundle after the rollout window.
    StaleBundle,
    /// The backend could not be reached. Nothing was sent.
    BackendUnavailable,
    /// The call was sent and no answer came.
    OutcomeUnknown,

    // ---- Gate 8: the response ---------------------------------------------
    /// The backend's response was withheld. If the backend acted, the receipt
    /// says so.
    ResponseWithheld,
}

impl Reason {
    /// Every reason, in declaration order. For reference documentation and
    /// exhaustive tests.
    pub const ALL: &'static [Self] = &[
        Self::Unauthenticated,
        Self::InvalidToken,
        Self::Revoked,
        Self::ProofRequired,
        Self::TreeExpired,
        Self::RateLimited,
        Self::CallBudgetExhausted,
        Self::BudgetExhausted,
        Self::Overloaded,
        Self::RouteForbidden,
        Self::MalformedRequest,
        Self::HeaderBodyMismatch,
        Self::TooLarge,
        Self::InvalidArguments,
        Self::ToolUnavailable,
        Self::UnsupportedOperation,
        Self::PolicyDenied,
        Self::PolicyError,
        Self::InsufficientScope,
        Self::InvalidTarget,
        Self::HopBudgetExhausted,
        Self::TreeSuspended,
        Self::EvaluationKeyCustody,
        Self::InspectionBlocked,
        Self::ApprovalRequired,
        Self::ApprovalPendingGroup,
        Self::ApprovalDenied,
        Self::ApprovalExpired,
        Self::ApprovalVoid,
        Self::ApproverUnavailable,
        Self::ApprovalLimit,
        Self::ApprovalCapacity,
        Self::DependencyUnavailable,
        Self::RecordUnavailable,
        Self::StaleFreshness,
        Self::StaleBundle,
        Self::BackendUnavailable,
        Self::OutcomeUnknown,
        Self::ResponseWithheld,
    ];

    /// The text a caller sees. Stable: part of the public interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::InvalidToken => "invalid_token",
            Self::Revoked => "revoked",
            Self::ProofRequired => "proof_required",
            Self::TreeExpired => "tree_expired",
            Self::RateLimited => "rate_limited",
            Self::CallBudgetExhausted => "call_budget_exhausted",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Overloaded => "overloaded",
            Self::RouteForbidden => "route_forbidden",
            Self::MalformedRequest => "malformed_request",
            Self::HeaderBodyMismatch => "header_body_mismatch",
            Self::TooLarge => "too_large",
            Self::InvalidArguments => "invalid_arguments",
            Self::ToolUnavailable => "tool_unavailable",
            Self::UnsupportedOperation => "unsupported_operation",
            Self::PolicyDenied => "policy_denied",
            Self::PolicyError => "policy_error",
            Self::InsufficientScope => "insufficient_scope",
            Self::InvalidTarget => "invalid_target",
            Self::HopBudgetExhausted => "hop_budget_exhausted",
            Self::TreeSuspended => "tree_suspended",
            Self::EvaluationKeyCustody => "evaluation_key_custody",
            Self::InspectionBlocked => "inspection_blocked",
            Self::ApprovalRequired => "approval_required",
            Self::ApprovalPendingGroup => "approval_pending_group",
            Self::ApprovalDenied => "approval_denied",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalVoid => "approval_void",
            Self::ApproverUnavailable => "approver_unavailable",
            Self::ApprovalLimit => "approval_limit",
            Self::ApprovalCapacity => "approval_capacity",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::RecordUnavailable => "record_unavailable",
            Self::StaleFreshness => "stale_freshness",
            Self::StaleBundle => "stale_bundle",
            Self::BackendUnavailable => "backend_unavailable",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ResponseWithheld => "response_withheld",
        }
    }

    /// What the caller should do about it.
    #[must_use]
    pub const fn kind(self) -> ReasonKind {
        match self {
            Self::RateLimited
            | Self::CallBudgetExhausted
            | Self::BudgetExhausted
            | Self::Overloaded
            | Self::ApprovalLimit => ReasonKind::Throttled,
            Self::ApprovalCapacity
            | Self::DependencyUnavailable
            | Self::RecordUnavailable
            | Self::StaleFreshness
            | Self::StaleBundle
            | Self::BackendUnavailable => ReasonKind::Outage,
            Self::ApprovalRequired | Self::ApprovalPendingGroup => ReasonKind::Pending,
            Self::OutcomeUnknown => ReasonKind::OutcomeUnknown,
            Self::Unauthenticated
            | Self::InvalidToken
            | Self::Revoked
            | Self::ProofRequired
            | Self::TreeExpired
            | Self::RouteForbidden
            | Self::MalformedRequest
            | Self::HeaderBodyMismatch
            | Self::TooLarge
            | Self::InvalidArguments
            | Self::ToolUnavailable
            | Self::UnsupportedOperation
            | Self::PolicyDenied
            | Self::PolicyError
            | Self::InsufficientScope
            | Self::InvalidTarget
            | Self::HopBudgetExhausted
            | Self::TreeSuspended
            | Self::EvaluationKeyCustody
            | Self::InspectionBlocked
            | Self::ApprovalDenied
            | Self::ApprovalExpired
            | Self::ApprovalVoid
            | Self::ApproverUnavailable
            | Self::ResponseWithheld => ReasonKind::Refusal,
        }
    }

    /// The HTTP status that carries this reason.
    ///
    /// 503 is returned for outages only, and 504 only for an unknown outcome.
    /// A pending approval is carried as 403 where the protocol has no pause
    /// signal of its own; a protocol adapter that has one uses that instead.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        // Every variant is listed. Adding a reason must force a decision
        // here, so there is no catch-all arm.
        match self {
            Self::Unauthenticated
            | Self::InvalidToken
            | Self::Revoked
            | Self::ProofRequired
            | Self::TreeExpired => 401,
            Self::MalformedRequest | Self::HeaderBodyMismatch | Self::InvalidArguments => 400,
            Self::TooLarge => 413,
            Self::RateLimited
            | Self::CallBudgetExhausted
            | Self::BudgetExhausted
            | Self::Overloaded
            | Self::ApprovalLimit => 429,
            Self::ApprovalCapacity
            | Self::DependencyUnavailable
            | Self::RecordUnavailable
            | Self::StaleFreshness
            | Self::StaleBundle
            | Self::BackendUnavailable => 503,
            Self::OutcomeUnknown => 504,
            Self::RouteForbidden
            | Self::ToolUnavailable
            | Self::UnsupportedOperation
            | Self::PolicyDenied
            | Self::PolicyError
            | Self::InsufficientScope
            | Self::InvalidTarget
            | Self::HopBudgetExhausted
            | Self::TreeSuspended
            | Self::EvaluationKeyCustody
            | Self::InspectionBlocked
            | Self::ApprovalRequired
            | Self::ApprovalPendingGroup
            | Self::ApprovalDenied
            | Self::ApprovalExpired
            | Self::ApprovalVoid
            | Self::ApproverUnavailable
            | Self::ResponseWithheld => 403,
        }
    }

    /// The JSON-RPC error code that carries this reason inside a JSON-RPC
    /// response.
    ///
    /// This is the one table of JSON-RPC codes: the MCP adapter and the Envoy
    /// immediate response both read it, so a refusal carries the same code
    /// whichever path answers. A request that is not valid JSON-RPC is
    /// `-32600` and invalid arguments are `-32602`, the codes JSON-RPC 2.0
    /// itself defines; a header that disagrees with the body uses
    /// [`JSONRPC_HEADER_BODY_MISMATCH`], the code MCP defines; and every other
    /// reason uses [`JSONRPC_REFUSAL`]. No reason gets a code of the gateway's
    /// own choosing inside the range JSON-RPC reserves. A protocol adapter
    /// replaces the code for [`Reason::ApprovalRequired`] with the protocol's
    /// own pause signal where one exists.
    #[must_use]
    pub const fn jsonrpc_code(self) -> i32 {
        match self {
            Self::MalformedRequest => -32600,
            Self::InvalidArguments => -32602,
            Self::HeaderBodyMismatch => JSONRPC_HEADER_BODY_MISMATCH,
            Self::Unauthenticated
            | Self::InvalidToken
            | Self::Revoked
            | Self::ProofRequired
            | Self::TreeExpired
            | Self::RateLimited
            | Self::CallBudgetExhausted
            | Self::BudgetExhausted
            | Self::Overloaded
            | Self::RouteForbidden
            | Self::TooLarge
            | Self::ToolUnavailable
            | Self::UnsupportedOperation
            | Self::PolicyDenied
            | Self::PolicyError
            | Self::InsufficientScope
            | Self::InvalidTarget
            | Self::HopBudgetExhausted
            | Self::TreeSuspended
            | Self::EvaluationKeyCustody
            | Self::InspectionBlocked
            | Self::ApprovalRequired
            | Self::ApprovalPendingGroup
            | Self::ApprovalDenied
            | Self::ApprovalExpired
            | Self::ApprovalVoid
            | Self::ApproverUnavailable
            | Self::ApprovalLimit
            | Self::ApprovalCapacity
            | Self::DependencyUnavailable
            | Self::RecordUnavailable
            | Self::StaleFreshness
            | Self::StaleBundle
            | Self::BackendUnavailable
            | Self::OutcomeUnknown
            | Self::ResponseWithheld => JSONRPC_REFUSAL,
        }
    }

    /// Whether the response carries a `Retry-After` header.
    #[must_use]
    pub const fn carries_retry_after(self) -> bool {
        matches!(self.kind(), ReasonKind::Outage | ReasonKind::Throttled)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// Builds, from one list of names, a `match` over [`Reason`] with no
    /// wildcard arm and the same names as a slice. A reason added to the enum
    /// does not compile here until it is named in the list, and the test below
    /// then requires the list to equal [`Reason::ALL`].
    macro_rules! every_reason {
        ($($variant:ident),+ $(,)?) => {
            const fn is_named(reason: Reason) -> bool {
                match reason {
                    $(Reason::$variant)|+ => true,
                }
            }
            const NAMED: &[Reason] = &[$(Reason::$variant),+];
        };
    }

    every_reason! {
        Unauthenticated,
        InvalidToken,
        Revoked,
        ProofRequired,
        TreeExpired,
        RateLimited,
        CallBudgetExhausted,
        BudgetExhausted,
        Overloaded,
        RouteForbidden,
        MalformedRequest,
        HeaderBodyMismatch,
        TooLarge,
        InvalidArguments,
        ToolUnavailable,
        UnsupportedOperation,
        PolicyDenied,
        PolicyError,
        InsufficientScope,
        InvalidTarget,
        HopBudgetExhausted,
        TreeSuspended,
        EvaluationKeyCustody,
        InspectionBlocked,
        ApprovalRequired,
        ApprovalPendingGroup,
        ApprovalDenied,
        ApprovalExpired,
        ApprovalVoid,
        ApproverUnavailable,
        ApprovalLimit,
        ApprovalCapacity,
        DependencyUnavailable,
        RecordUnavailable,
        StaleFreshness,
        StaleBundle,
        BackendUnavailable,
        OutcomeUnknown,
        ResponseWithheld,
    }

    #[test]
    fn all_names_every_reason_once_in_declaration_order() {
        // `ALL` is written by hand and every other test walks it, so a reason
        // left out of it would be checked by none of them.
        assert_eq!(Reason::ALL, NAMED);
        for (index, reason) in Reason::ALL.iter().enumerate() {
            assert!(is_named(*reason));
            // A fieldless enum numbers its variants from zero in the order
            // they are declared, so this also rules out a repeat.
            assert_eq!(*reason as usize, index, "{reason} is out of order");
        }
    }

    #[test]
    fn a_refusal_is_never_reported_as_an_outage() {
        for reason in Reason::ALL {
            let status = reason.http_status();
            match reason.kind() {
                ReasonKind::Outage => {
                    assert_eq!(status, 503, "{reason}");
                    assert!(reason.carries_retry_after(), "{reason}");
                }
                ReasonKind::Refusal | ReasonKind::Pending => {
                    assert!((400..500).contains(&status), "{reason} must be a 4xx");
                    assert!(!reason.carries_retry_after(), "{reason}");
                }
                ReasonKind::Throttled => {
                    assert_eq!(status, 429, "{reason}");
                    assert!(reason.carries_retry_after(), "{reason}");
                }
                ReasonKind::OutcomeUnknown => {
                    assert_eq!(status, 504, "{reason}");
                    assert!(!reason.carries_retry_after(), "{reason}");
                }
            }
        }
    }

    #[test]
    fn a_policy_error_is_a_refusal() {
        assert_eq!(Reason::PolicyError.kind(), ReasonKind::Refusal);
        assert_eq!(Reason::PolicyError.http_status(), 403);
        assert_eq!(Reason::PolicyDenied.http_status(), 403);
        assert_eq!(Reason::DependencyUnavailable.http_status(), 503);
    }

    #[test]
    fn texts_are_unique_snake_case_and_match_serde() {
        let mut seen = BTreeSet::new();
        for reason in Reason::ALL {
            let text = reason.as_str();
            assert!(seen.insert(text), "duplicate reason text {text}");
            assert!(
                text.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{text}"
            );
            // The wire form (serde) and the text used for status mapping and
            // receipts must be the same string, in both directions.
            assert_eq!(
                serde_json::to_string(reason).unwrap(),
                format!("\"{text}\"")
            );
            let parsed: Reason = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(parsed, *reason);
        }
        for stage in [
            Stage::Authenticate,
            Stage::Authorize,
            Stage::InspectAndRecord,
        ] {
            let text = serde_json::to_string(&stage).unwrap();
            let parsed: Stage = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed, stage);
        }
    }

    #[test]
    fn refusal_code_avoids_codes_other_protocols_use() {
        const JSONRPC_RESERVED: std::ops::RangeInclusive<i32> = -32768..=-32000;
        const APPLICATION_BLOCK: std::ops::RangeInclusive<i32> = -31099..=-31000;
        assert_eq!(JSONRPC_REFUSAL, -31080);
        assert!(APPLICATION_BLOCK.contains(&JSONRPC_REFUSAL));
        for code in APPLICATION_BLOCK {
            assert!(!JSONRPC_RESERVED.contains(&code), "{code}");
        }
        // The specification's value sits inside the range MCP reserves and is
        // not the constant's value.
        assert!(JSONRPC_RESERVED.contains(&-32080));
        assert_ne!(JSONRPC_REFUSAL, -32080);
        assert_ne!(JSONRPC_REFUSAL, -32001);
        assert_ne!(JSONRPC_REFUSAL, JSONRPC_URL_ELICITATION_REQUIRED);
        // The specification's own codes keep their values.
        assert!(JSONRPC_RESERVED.contains(&JSONRPC_HEADER_BODY_MISMATCH));
        assert!(JSONRPC_RESERVED.contains(&JSONRPC_URL_ELICITATION_REQUIRED));
        assert_eq!(Reason::OutcomeUnknown.jsonrpc_code(), JSONRPC_REFUSAL);
        assert_eq!(Reason::ApprovalPendingGroup.jsonrpc_code(), JSONRPC_REFUSAL);
        assert_eq!(Reason::HeaderBodyMismatch.jsonrpc_code(), -32020);
    }

    #[test]
    fn stages_are_numbered_in_order() {
        let stages = [
            Stage::Authenticate,
            Stage::VerifyTokens,
            Stage::Admit,
            Stage::Validate,
            Stage::Authorize,
            Stage::InspectRequest,
            Stage::Dispatch,
            Stage::InspectAndRecord,
        ];
        for (i, stage) in stages.iter().enumerate() {
            assert_eq!(usize::from(stage.gate()), i + 1);
            assert_eq!(stage.as_str(), format!("gate{}", i + 1));
        }
    }
}
