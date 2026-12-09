//! What a caller is given for each reason: its text, its kind, the HTTP status
//! and the JSON-RPC code.
//!
//! `Reason::http_status` has no catch-all arm, so the compiler makes sure that
//! every reason has a status. It cannot make sure the status is the right one.
//! The unit tests beside it fix the class of status by the reason's kind (an
//! outage is a 503, a throttle a 429, a refusal some 4xx). That leaves a
//! refusal free to move between 400, 401, 403 and 413, and a throttle free to be
//! recast as a refusal and keep its 429, and a client acts on every one of
//! those: a 401 invites it to sign in again and a 403 does not, a 429 or a 503
//! says to wait and a 403 says not to retry. The text is what callers match on,
//! and for most reasons no test spells it out.
//!
//! The table below is written out, one row per reason in the order of the
//! gates, and is not derived from the crate. A row is pinned to the
//! specification where the specification gives its status: the status table
//! (architecture.md, "Status and error codes"), the "On failure" column of the
//! lifecycle table for the gate that produces the reason, or the passage that
//! names it (`approval_capacity` under "Human approval", `record_unavailable`
//! under "Observability and audit"). A row marked `as built` has no status in
//! any of those places and is pinned as the crate has it, so changing it is a
//! decision that shows in this file.
//!
//! `Reason` is `#[non_exhaustive]`, so a test in another crate cannot match it
//! exhaustively. A reason added to the enum and to every `match` but not to
//! `Reason::ALL` would therefore not be seen here, or by any other test that
//! walks `ALL`. The test inside the crate,
//! `all_names_every_reason_once_in_declaration_order`, is what catches that:
//! its `match` has no wildcard arm, so the new reason does not compile until
//! it is named there, and the names must equal `ALL`.

use std::collections::BTreeSet;

use tatarus_core::{Reason, ReasonKind as K};

/// One reason as a caller sees it: the reason, its text, its kind, its HTTP
/// status and its JSON-RPC code.
type Row = (Reason, &'static str, K, u16, i32);

/// A refusal, a limit, an outage or an unknown outcome inside JSON-RPC
/// (architecture.md, "Status and error codes", which names `-32080`). The
/// value is `-31080`: the specification's `80` in the application block below
/// the range JSON-RPC 2.0 reserves, because MCP 2026-07-28 reserves `-32080`
/// (spec issue S4, deviation D14, ADR 0013).
const APP: i32 = -31080;

// One row to a line, aligned by hand: rustfmt would put every field of a row on a line of
// its own, and a table is read down its columns.
#[rustfmt::skip]
const TABLE: &[Row] = &[
    // Gate 1, "Connection refused, or 401", and gate 2, "401".
    (Reason::Unauthenticated,       "unauthenticated",        K::Refusal,        401, APP),
    (Reason::InvalidToken,          "invalid_token",          K::Refusal,        401, APP),
    (Reason::Revoked,               "revoked",                K::Refusal,        401, APP),
    (Reason::ProofRequired,         "proof_required",         K::Refusal,        401, APP),
    (Reason::TreeExpired,           "tree_expired",           K::Refusal,        401, APP),
    // Gate 3, "429, or 403": a limit is a 429 with a Retry-After, and the
    // route's own rules are a decision.
    (Reason::RateLimited,           "rate_limited",           K::Throttled,      429, APP),
    (Reason::CallBudgetExhausted,   "call_budget_exhausted",  K::Throttled,      429, APP),
    (Reason::BudgetExhausted,       "budget_exhausted",       K::Throttled,      429, APP),
    (Reason::Overloaded,            "overloaded",             K::Throttled,      429, APP),
    (Reason::RouteForbidden,        "route_forbidden",        K::Refusal,        403, APP),
    // Gate 4, "413, 400, or deny". JSON-RPC has codes of its own for a request
    // that is not valid and for arguments that do not fit, and the specification
    // names -32020 for a header that disagrees with the body.
    (Reason::MalformedRequest,      "malformed_request",      K::Refusal,        400, -32600),
    (Reason::HeaderBodyMismatch,    "header_body_mismatch",   K::Refusal,        400, -32020),
    (Reason::TooLarge,              "too_large",              K::Refusal,        413, APP),
    (Reason::InvalidArguments,      "invalid_arguments",      K::Refusal,        400, -32602),
    // as built: "deny" and "hidden" give no number.
    (Reason::ToolUnavailable,       "tool_unavailable",       K::Refusal,        403, APP),
    // as built.
    (Reason::UnsupportedOperation,  "unsupported_operation",  K::Refusal,        403, APP),
    // Gate 5, "403", and "a token that lacks a scope" in the status table. A
    // decision that could not be computed is a deny, and only a dependency that
    // misses its deadline is a 503.
    (Reason::PolicyDenied,          "policy_denied",          K::Refusal,        403, APP),
    (Reason::PolicyError,           "policy_error",           K::Refusal,        403, APP),
    (Reason::InsufficientScope,     "insufficient_scope",     K::Refusal,        403, APP),
    (Reason::InvalidTarget,         "invalid_target",         K::Refusal,        403, APP),
    (Reason::HopBudgetExhausted,    "hop_budget_exhausted",   K::Refusal,        403, APP),
    (Reason::TreeSuspended,         "tree_suspended",         K::Refusal,        403, APP),
    (Reason::EvaluationKeyCustody,  "evaluation_key_custody", K::Refusal,        403, APP),
    // "Denied by policy or by an inspection verdict", 403.
    (Reason::InspectionBlocked,     "inspection_blocked",     K::Refusal,        403, APP),
    // Gate 7. A call held for a person is a 403 where the protocol has no pause
    // signal of its own (as built). Inside JSON-RPC it is the refusal code
    // (-31080, for the specification's -32080), which the
    // specification names for a group; an adapter replaces the code for the
    // user's own approval where the protocol has a pause signal.
    (Reason::ApprovalRequired,      "approval_required",      K::Pending,        403, APP),
    (Reason::ApprovalPendingGroup,  "approval_pending_group", K::Pending,        403, APP),
    // as built.
    (Reason::ApprovalDenied,        "approval_denied",        K::Refusal,        403, APP),
    // as built.
    (Reason::ApprovalExpired,       "approval_expired",       K::Refusal,        403, APP),
    // "a voided preview", 403.
    (Reason::ApprovalVoid,          "approval_void",          K::Refusal,        403, APP),
    // as built: "refused at once", with no number.
    (Reason::ApproverUnavailable,   "approver_unavailable",   K::Refusal,        403, APP),
    // as built: a limit per requester, with no number.
    (Reason::ApprovalLimit,         "approval_limit",         K::Throttled,      429, APP),
    // "refused with 503 and Retry-After" beyond the pending tickets of a group.
    (Reason::ApprovalCapacity,      "approval_capacity",      K::Outage,         503, APP),
    // 503: "A dependency is down or late".
    (Reason::DependencyUnavailable, "dependency_unavailable", K::Outage,         503, APP),
    // 503: "The call gets 503. Nothing runs unrecorded".
    (Reason::RecordUnavailable,     "record_unavailable",     K::Outage,         503, APP),
    // 503: the node's freshness timestamp is stale, or its bundle is older than
    // the rollout window allows.
    (Reason::StaleFreshness,        "stale_freshness",        K::Outage,         503, APP),
    (Reason::StaleBundle,           "stale_bundle",           K::Outage,         503, APP),
    // as built: a backend that could not be reached is an outage, not a
    // decision.
    (Reason::BackendUnavailable,    "backend_unavailable",    K::Outage,         503, APP),
    // 504: "A state-changing call was sent and its outcome could not be
    // established", with no Retry-After, and the refusal code inside JSON-RPC
    // (-31080, for the specification's -32080).
    (Reason::OutcomeUnknown,        "outcome_unknown",        K::OutcomeUnknown, 504, APP),
    // Gate 8. as built.
    (Reason::ResponseWithheld,      "response_withheld",      K::Refusal,        403, APP),
];

/// The application code is outside the range JSON-RPC 2.0 reserves and is not
/// the value the specification text names, which MCP 2026-07-28 reserves.
#[test]
fn the_application_code_is_outside_the_reserved_range_and_is_not_the_specifications() {
    const JSONRPC_RESERVED: std::ops::RangeInclusive<i32> = -32768..=-32000;
    assert_eq!(tatarus_core::JSONRPC_REFUSAL, APP);
    assert!(!JSONRPC_RESERVED.contains(&APP));
    assert!(JSONRPC_RESERVED.contains(&-32080));
    assert_ne!(APP, -32080);
    for &reason in Reason::ALL {
        let code = reason.jsonrpc_code();
        // Every code is either the application code or one the specification,
        // JSON-RPC 2.0 or MCP defines; the reserved range is never entered
        // with a code of the gateway's own choosing.
        assert!(
            code == APP || [-32600, -32602, -32020].contains(&code),
            "{reason}: {code}"
        );
    }
}

#[test]
fn each_reason_is_answered_as_the_table_says() {
    for &(reason, text, kind, status, code) in TABLE {
        assert_eq!(reason.as_str(), text, "{reason}: text");
        assert_eq!(reason.kind(), kind, "{reason}: kind");
        assert_eq!(reason.http_status(), status, "{reason}: HTTP status");
        assert_eq!(reason.jsonrpc_code(), code, "{reason}: JSON-RPC code");
    }
}

#[test]
fn the_table_names_every_reason_once_and_only_those() {
    let in_table: BTreeSet<&str> = TABLE.iter().map(|row| row.1).collect();
    assert_eq!(in_table.len(), TABLE.len(), "a text is listed twice");

    let in_crate: BTreeSet<&str> = Reason::ALL.iter().map(|reason| reason.as_str()).collect();
    let without_a_row: Vec<_> = in_crate.difference(&in_table).collect();
    let without_a_reason: Vec<_> = in_table.difference(&in_crate).collect();
    assert!(
        without_a_row.is_empty(),
        "reasons with no row: {without_a_row:?}"
    );
    assert!(
        without_a_reason.is_empty(),
        "rows for no reason: {without_a_reason:?}"
    );
}

/// The rule behind the table, for any reason: a status says what kind of answer
/// it is, in both directions, so a row added to the table cannot break it.
#[test]
fn a_status_says_what_kind_of_answer_it_is() {
    for reason in Reason::ALL {
        let (kind, status) = (reason.kind(), reason.http_status());

        // 429, 503 and 504 each belong to one kind, and that kind has no other
        // status. "Never used for a refusal" is the 503 half of it.
        assert_eq!(status == 429, kind == K::Throttled, "{reason}");
        assert_eq!(status == 503, kind == K::Outage, "{reason}");
        assert_eq!(status == 504, kind == K::OutcomeUnknown, "{reason}");

        // The caller is told to wait for exactly the first two.
        assert_eq!(
            reason.carries_retry_after(),
            matches!(status, 429 | 503),
            "{reason}"
        );

        // What is left is a decision about the call: a client error, and not
        // the one that asks the caller to come back later.
        if matches!(kind, K::Refusal | K::Pending) {
            assert!(
                (400..500).contains(&status) && status != 429,
                "{reason}: {status}"
            );
        }
        // A call held for a person has no status of its own here.
        if kind == K::Pending {
            assert_eq!(status, 403, "{reason}");
        }
    }
}
