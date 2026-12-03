//! What callers are told (spec: *Request lifecycle*, status codes and
//! cross-gate rules).
//!
//! Three kinds of failure stay distinct all the way to the wire, because a
//! client acts differently on each:
//!
//! * a **refusal** (4xx, JSON-RPC `-32080`): do not retry the same request;
//! * an **outage** (503 with `Retry-After`): nothing was decided, retry later;
//!   never reported as a denial;
//! * an **unknown outcome** (504, `-32080` reason `outcome_unknown`, with the
//!   operation id and no `Retry-After`): the request may have taken effect;
//!   never retried automatically.
//!
//! Callers get a reason from a short fixed list, the gate (stage) and the
//! trace id. Policy text, rule ids and inspection detail never leave the
//! Engine: they go to the receipt (denial probing, spec principle 7).

use std::fmt;

use tatarus_canon::{Number, Object, Value};

/// JSON-RPC code for every refusal and for `outcome_unknown` (the spec avoids
/// `-32001` and `-32042`, which other stacks already use).
pub const JSONRPC_REFUSAL: i64 = -32_080;
/// JSON-RPC code when a mirrored header disagrees with the body.
pub const JSONRPC_HEADER_MISMATCH: i64 = -32_020;
/// JSON-RPC parse error (standard).
pub const JSONRPC_PARSE_ERROR: i64 = -32_700;
/// JSON-RPC invalid request (standard).
pub const JSONRPC_INVALID_REQUEST: i64 = -32_600;
/// JSON-RPC code for an outage. The specification fixes the HTTP status (503
/// with `Retry-After`) but not a JSON-RPC code; `-32603` is the standard
/// internal-error code and is provisional (Coordination ledger open question).
pub const JSONRPC_UNAVAILABLE: i64 = -32_603;

/// The gate that produced an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Gate 4: validate.
    Validate = 4,
    /// Gate 5: authorize.
    Authorize = 5,
    /// Gate 6: inspect request.
    InspectRequest = 6,
    /// Gate 7: preview, approve, dispatch.
    Dispatch = 7,
    /// Gate 8: inspect response and record.
    InspectResponse = 8,
}

impl Stage {
    /// Gate number.
    #[must_use]
    pub fn number(self) -> u8 {
        self as u8
    }
}

/// The fixed list of reasons a caller may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Body is not valid JSON or not a well-formed request (400).
    MalformedRequest,
    /// A mirrored header (`Mcp-Method`, `Mcp-Name`) disagrees with the body (400).
    HeaderBodyMismatch,
    /// Over the size or depth limit (413).
    OverLimit,
    /// The tool is not in the Registry for this route (403). Indistinguishable
    /// from a tool that does not exist.
    ToolNotApproved,
    /// The tool's live definition is not currently verified against its pin (403).
    ToolNotVerified,
    /// Policy refused (403).
    PolicyDenied,
    /// Policy could not be evaluated; errors deny (403).
    PolicyError,
    /// Inspection refused the request (403).
    InspectionDenied,
    /// A person must approve; the enforcement point opens a ticket (403).
    ApprovalRequired,
    /// A group must approve; a pending ticket exists (403).
    ApprovalPendingGroup,
    /// The approval does not match the request about to be sent (403).
    ApprovalVoid,
    /// The approval ticket has expired (403).
    ApprovalExpired,
    /// The Token Service refused to mint (403).
    TokenRefused,
    /// The response was withheld by gate 8 (403). The call itself may have
    /// committed; the receipt records both.
    ResponseWithheld,
    /// A dependency was unavailable or late (503).
    DependencyUnavailable,
    /// The audit write-ahead log could not record the call (503).
    AuditUnavailable,
    /// The tool's pin was last verified longer ago than `pinMaxAge` (503).
    PinStale,
    /// The request was sent and no answer came back (504).
    OutcomeUnknown,
}

impl Reason {
    /// Wire code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::MalformedRequest => "malformed_request",
            Self::HeaderBodyMismatch => "header_body_mismatch",
            Self::OverLimit => "over_limit",
            Self::ToolNotApproved => "tool_not_approved",
            Self::ToolNotVerified => "tool_not_verified",
            Self::PolicyDenied => "policy_denied",
            Self::PolicyError => "policy_error",
            Self::InspectionDenied => "inspection_denied",
            Self::ApprovalRequired => "approval_required",
            Self::ApprovalPendingGroup => "approval_pending_group",
            Self::ApprovalVoid => "approval_void",
            Self::ApprovalExpired => "approval_expired",
            Self::TokenRefused => "token_refused",
            Self::ResponseWithheld => "response_withheld",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::AuditUnavailable => "audit_unavailable",
            Self::PinStale => "pin_stale",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }

    /// Which kind of failure this is.
    #[must_use]
    pub fn kind(self) -> FailureKind {
        match self {
            Self::DependencyUnavailable | Self::AuditUnavailable | Self::PinStale => {
                FailureKind::Outage
            }
            Self::OutcomeUnknown => FailureKind::OutcomeUnknown,
            _ => FailureKind::Refusal,
        }
    }

    /// HTTP status.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Self::MalformedRequest | Self::HeaderBodyMismatch => 400,
            Self::OverLimit => 413,
            Self::DependencyUnavailable | Self::AuditUnavailable | Self::PinStale => 503,
            Self::OutcomeUnknown => 504,
            _ => 403,
        }
    }

    /// JSON-RPC error code.
    #[must_use]
    pub fn jsonrpc_code(self) -> i64 {
        match self {
            Self::MalformedRequest => JSONRPC_PARSE_ERROR,
            Self::HeaderBodyMismatch => JSONRPC_HEADER_MISMATCH,
            Self::OverLimit => JSONRPC_INVALID_REQUEST,
            Self::DependencyUnavailable | Self::AuditUnavailable | Self::PinStale => {
                JSONRPC_UNAVAILABLE
            }
            _ => JSONRPC_REFUSAL,
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Refusal, outage or unknown outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Do not retry the same request.
    Refusal,
    /// Nothing was decided; retry after `Retry-After`.
    Outage,
    /// The request may have taken effect; never retried automatically.
    OutcomeUnknown,
}

/// Default `Retry-After` for outages, seconds.
pub const DEFAULT_RETRY_AFTER_SECS: u32 = 1;

/// The answer a caller receives when the Engine does not forward a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerError {
    /// Fixed reason.
    pub reason: Reason,
    /// Gate.
    pub stage: Stage,
    /// Trace id of the request, for support.
    pub trace_id: Option<String>,
    /// Operation id, for `outcome_unknown` (and when a mint is held by an
    /// open operation, the id of that operation).
    pub op_id: Option<String>,
    /// `Retry-After` seconds for outages; never set otherwise.
    pub retry_after_secs: Option<u32>,
}

impl CallerError {
    /// A refusal or unknown outcome at `stage`.
    #[must_use]
    pub fn new(reason: Reason, stage: Stage) -> Self {
        let retry_after_secs =
            (reason.kind() == FailureKind::Outage).then_some(DEFAULT_RETRY_AFTER_SECS);
        Self {
            reason,
            stage,
            trace_id: None,
            op_id: None,
            retry_after_secs,
        }
    }

    /// With an operation id.
    #[must_use]
    pub fn with_op(mut self, op_id: impl Into<String>) -> Self {
        self.op_id = Some(op_id.into());
        self
    }

    /// HTTP status.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        self.reason.http_status()
    }

    /// The JSON-RPC error response for request `id` (`null` when the request
    /// id could not be read). The message is the reason code: never policy
    /// text.
    #[must_use]
    pub fn jsonrpc(&self, id: Option<&Value>) -> Value {
        let mut data = Object::new();
        let mut put = |k: &str, v: Value| {
            // Keys are distinct literals; insertion cannot collide.
            let _ = data.insert(k, v);
        };
        put("reason", Value::String(self.reason.code().to_owned()));
        put("stage", int(u64::from(self.stage.number())));
        if let Some(t) = &self.trace_id {
            put("traceId", Value::String(t.clone()));
        }
        if let Some(op) = &self.op_id {
            put("opId", Value::String(op.clone()));
        }
        if let Some(secs) = self.retry_after_secs {
            put("retryAfter", int(u64::from(secs)));
        }
        let mut error = Object::new();
        let _ = error.insert("code", int_signed(self.reason.jsonrpc_code()));
        let _ = error.insert("message", Value::String(self.reason.code().to_owned()));
        let _ = error.insert("data", Value::Object(data));
        let mut out = Object::new();
        let _ = out.insert("jsonrpc", Value::String("2.0".to_owned()));
        let _ = out.insert("id", id.cloned().unwrap_or(Value::Null));
        let _ = out.insert("error", Value::Object(error));
        Value::Object(out)
    }
}

impl fmt::Display for CallerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at gate {}", self.reason, self.stage.number())
    }
}

impl std::error::Error for CallerError {}

fn int(n: u64) -> Value {
    i64::try_from(n).map_or(Value::Null, int_signed)
}

fn int_signed(n: i64) -> Value {
    Number::from_i64(n).map_or(Value::Null, Value::Number)
}
