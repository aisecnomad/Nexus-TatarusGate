//! Risk router, deep-path auditor contract, pending audit tickets, outage behaviour and multimodal policy (`INS-133..200`, `INS-216..235`).
//!
//! The router decides whether a call escalates from the fast path to the deep
//! path, constructs a minimal [`AuditorView`] without the agent's raw trace or
//! raw tool outputs (`INS-140`, `INS-141`), enforces the different-model-family
//! rule (`INS-153`), manages byte-bound [`PendingAuditTicket`]s in hold mode
//! (`INS-172..183`), and ensures a high-impact action is **never** passed
//! unaudited when the deep path is down (`INS-184..186`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    ActionClass, ActionClasses, Assurance, Clock, DataZone, EnforcementMode, Reason, Sha256Digest,
    TaintFlags, TaintView, TicketId, ToolName, Txn, UnixMillis,
};
use tatarus_crypto::sha256;
use thiserror::Error;

use crate::fast_path::{DetectorPin, FindingCategory, InspectionAction};
use crate::normalize::normalize_for_screening;
use crate::streaming::DEFAULT_MAX_TOOL_CALL_BYTES;

/// Maximum byte length of the short reason returned by an auditor (`INS-154`).
pub const MAX_AUDITOR_REASON_BYTES: usize = 256;

/// Default inline deep-path deadline in milliseconds (`INS-171`).
pub const DEFAULT_INLINE_DEADLINE: Duration = Duration::from_millis(1_000);

/// Default hold-mode blocking wait before issuing an `audit_pending` ticket
/// (`INS-172`, `INS-174`).
pub const DEFAULT_HOLD_DEADLINE: Duration = Duration::from_millis(2_000);

/// Default lifetime of a [`PendingAuditTicket`] before automatic expiry (`15m`).
pub const DEFAULT_PENDING_TICKET_TTL: Duration = Duration::from_secs(15 * 60);

/// Default capacity of a [`PendingAuditTicketStore`].
pub const DEFAULT_MAX_PENDING_TICKETS: usize = 4_096;

/// Default number of unexpired tickets, including terminal (redeemed or voided)
/// tombstones, one delegation transaction may hold in a
/// [`PendingAuditTicketStore`]. The store knows no identity beyond [`Txn`], so
/// this bounds what a single transaction can take from the shared capacity.
///
/// Tombstones count until they expire, so a transaction that opens more than this
/// many audit-lane tickets within one ticket lifetime is refused with
/// `TicketTxnQuotaExceeded` even if every earlier ticket is spent; a delegation
/// tree may make many more calls than this (`callsPerTxn` defaults to 200), so a
/// deployment whose trees open audit-lane tickets at that rate must raise the limit
/// with `PendingAuditTicketStore::with_limits`. No production caller constructs the
/// store yet.
pub const DEFAULT_MAX_PENDING_TICKETS_PER_TXN: usize = 16;

/// Default total request bytes a [`PendingAuditTicketStore`] may retain
/// across all tickets (`64 MiB`). Bounds the request bytes a caller can pin by
/// cycling through many [`Txn`] values, which the per-transaction quota cannot
/// see. It counts request lengths, not allocator memory, so the process can hold
/// somewhat more than this.
pub const DEFAULT_MAX_PENDING_TICKET_BYTES: usize = 64 * 1024 * 1024;

/// Maximum canonical request size a [`PendingAuditTicket`] will hold. Matches
/// the streaming tool-call bound, so any request the gateway can assemble fits.
pub const MAX_TICKET_REQUEST_BYTES: usize = DEFAULT_MAX_TOOL_CALL_BYTES;

/// Risk-router mode configured per route (`INS-133`, `INS-134`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouterMode {
    /// Run only the fast path. Forbidden on code-execution and
    /// financial-transaction routes (`INS-134`).
    FastOnly,
    /// Run the deep path when any risk trigger fires. Default (`INS-133`).
    #[default]
    DeepOnRisk,
    /// Always run the deep path on every call on this route.
    DeepAlways,
}

/// Deep-path deadline handling mode (`INS-169..174`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeepPathMode {
    /// Non-high-impact routes: on deadline miss, continue with fast-path only
    /// and raise tree taint (`INS-171`).
    Inline,
    /// Default on every high-impact route (`INS-172`): on deadline miss,
    /// issue a byte-bound `audit_pending` ticket and do not dispatch
    /// (`INS-174`).
    Hold,
}

/// Errors returned when validating route inspection configuration or deep-path
/// invariants.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouterError {
    /// `FastOnly` is forbidden on routes carrying code execution or financial
    /// transactions (`INS-134`).
    #[error("fast_only mode is forbidden on routes carrying `{0}`")]
    FastOnlyForbidden(ActionClass),
    /// Auditor model family matches the agent's model family (`INS-153`).
    #[error(
        "auditor model family `{auditor_family}` must differ from agent model family `{agent_family}`"
    )]
    SameModelFamily {
        /// Agent's model family.
        agent_family: String,
        /// Auditor's model family.
        auditor_family: String,
    },
    /// Model family identifier was blank.
    #[error("model family identifier must not be empty")]
    EmptyModelFamily,
    /// Pending ticket cannot be redeemed in its current state.
    #[error("pending audit ticket is not redeemable (state: {0:?})")]
    TicketNotRedeemable(PendingTicketState),
    /// Caller delegation tree (`txn`) does not match the ticket's bound `txn`.
    #[error("pending audit ticket belongs to a different delegation transaction")]
    TicketTxnMismatch,
    /// Pending audit ticket has expired (`now >= expires_at`).
    #[error("pending audit ticket expired at {expires_at:?} (now: {now:?})")]
    TicketExpired {
        /// Ticket expiry timestamp.
        expires_at: UnixMillis,
        /// Current clock timestamp.
        now: UnixMillis,
    },
    /// Ticket TTL was zero or negative (`expires_at <= created_at`).
    #[error("pending audit ticket TTL must be positive")]
    InvalidTicketTtl,
    /// Duplicate ticket ID submitted to [`PendingAuditTicketStore`].
    #[error("pending audit ticket `{0}` already exists in store")]
    DuplicateTicketId(TicketId),
    /// Ticket ID does not exist in [`PendingAuditTicketStore`].
    #[error("pending audit ticket `{0}` not found in store")]
    UnknownTicketId(TicketId),
    /// [`PendingAuditTicketStore`] capacity reached.
    #[error("pending audit ticket store full (max_tickets={max_tickets})")]
    TicketStoreFull {
        /// Configured store capacity.
        max_tickets: usize,
    },
    /// Request bytes exceed [`MAX_TICKET_REQUEST_BYTES`].
    #[error("pending audit ticket request is {len} bytes, above the {max} byte limit")]
    TicketRequestTooLarge {
        /// Offered request length.
        len: usize,
        /// Maximum accepted request length.
        max: usize,
    },
    /// The delegation transaction already holds its quota of unexpired tickets
    /// (terminal tombstones included).
    #[error("delegation transaction already holds {max_per_txn} pending audit tickets")]
    TicketTxnQuotaExceeded {
        /// Configured per-transaction ticket quota.
        max_per_txn: usize,
    },
    /// Accepting the ticket would exceed the store's retained-bytes budget.
    #[error("pending audit ticket store request-byte budget of {max_bytes} bytes exhausted")]
    TicketBytesBudgetExceeded {
        /// Configured retained-bytes budget.
        max_bytes: usize,
    },
}

/// Validated per-route inspection routing configuration (`INS-133`, `INS-134`, `INS-172`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteInspectionConfig {
    /// Router escalation mode.
    pub router_mode: RouterMode,
    /// Deep-path deadline mode (`Hold` by default on high-impact routes).
    pub deep_path_mode: DeepPathMode,
    /// Inline deadline.
    pub inline_deadline: Duration,
    /// Hold-mode wait before returning a pending ticket.
    pub hold_deadline: Duration,
    /// Action classes permitted on this route.
    pub route_classes: ActionClasses,
}

impl RouteInspectionConfig {
    /// Constructs a validated route inspection configuration.
    ///
    /// * Rejects [`RouterMode::FastOnly`] when `route_classes` contains
    ///   [`ActionClass::CodeExecution`] or
    ///   [`ActionClass::FinancialTransaction`] (`INS-134`).
    /// * Defaults `deep_path_mode` to [`DeepPathMode::Hold`] whenever
    ///   `route_classes.is_high_impact()` (`INS-172`).
    ///
    /// # Errors
    /// Returns [`RouterError::FastOnlyForbidden`] when `FastOnly` is requested
    /// on a forbidden class.
    pub fn new(
        router_mode: RouterMode,
        deep_path_mode: Option<DeepPathMode>,
        route_classes: ActionClasses,
    ) -> Result<Self, RouterError> {
        if router_mode == RouterMode::FastOnly {
            if route_classes.contains(ActionClass::CodeExecution) {
                return Err(RouterError::FastOnlyForbidden(ActionClass::CodeExecution));
            }
            if route_classes.contains(ActionClass::FinancialTransaction) {
                return Err(RouterError::FastOnlyForbidden(
                    ActionClass::FinancialTransaction,
                ));
            }
        }
        let resolved_deep_mode = deep_path_mode.unwrap_or_else(|| {
            if route_classes.is_high_impact() {
                DeepPathMode::Hold
            } else {
                DeepPathMode::Inline
            }
        });
        Ok(Self {
            router_mode,
            deep_path_mode: resolved_deep_mode,
            inline_deadline: DEFAULT_INLINE_DEADLINE,
            hold_deadline: DEFAULT_HOLD_DEADLINE,
            route_classes,
        })
    }
}

/// Specific trigger(s) that caused the risk router to escalate to the deep
/// path (`INS-135..138`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTrigger {
    /// Route configured as `deep_always`.
    RouteAlways,
    /// Tool belongs to a high-impact action class (`INS-135`).
    HighImpactAction,
    /// Delegation tree is tainted or its taint view is unknown (`INS-136`).
    TaintedTree,
    /// Fast-path score fell in the detector's uncertain band (`INS-137`).
    UncertainFastPathScore,
    /// Policy explicitly requested an audit on this route (`INS-138`).
    PolicyRequestedAudit,
}

/// Inputs evaluated by the risk router for one call.
#[derive(Debug, Clone)]
pub struct RoutingInput {
    /// Tool's Registry action classes.
    pub tool_classes: ActionClasses,
    /// Live taint view of the delegation tree (`Unknown` reads as fully tainted).
    pub tree_taint: TaintView,
    /// Whether any fast-path detector scored in its uncertain band.
    pub uncertain_fast_path_score: bool,
    /// Whether policy requested an audit for this call/route.
    pub policy_requested_audit: bool,
}

/// Router decision: either stay on the fast path or escalate to the deep path
/// with the exact triggers that fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingDecision {
    /// Fast path suffices for this call.
    FastPathOnly,
    /// Escalate to the deep-path auditor (or larger content classifier).
    EscalateToDeepPath {
        /// Non-empty list of triggers that fired.
        triggers: Vec<EscalationTrigger>,
        /// Deadline handling mode to apply (always `Hold` for high-impact
        /// calls).
        mode: DeepPathMode,
    },
}

/// Evaluates whether a call escalates to the deep path (`INS-133..138`, `INS-172`).
#[must_use]
pub fn route_inspection(config: &RouteInspectionConfig, input: &RoutingInput) -> RoutingDecision {
    if config.router_mode == RouterMode::FastOnly
        && !input.tool_classes.is_high_impact()
        && !input.policy_requested_audit
    {
        return RoutingDecision::FastPathOnly;
    }

    let mut triggers = Vec::new();
    if config.router_mode == RouterMode::DeepAlways {
        triggers.push(EscalationTrigger::RouteAlways);
    }
    if input.tool_classes.is_high_impact() {
        triggers.push(EscalationTrigger::HighImpactAction);
    }
    if input.tree_taint.effective().is_tainted() {
        triggers.push(EscalationTrigger::TaintedTree);
    }
    if input.uncertain_fast_path_score {
        triggers.push(EscalationTrigger::UncertainFastPathScore);
    }
    if input.policy_requested_audit {
        triggers.push(EscalationTrigger::PolicyRequestedAudit);
    }

    if triggers.is_empty() {
        RoutingDecision::FastPathOnly
    } else {
        // High-impact calls always take Hold mode even if the route default
        // was Inline (`INS-172`, `INS-186`).
        let mode = if input.tool_classes.is_high_impact() {
            DeepPathMode::Hold
        } else {
            config.deep_path_mode
        };
        RoutingDecision::EscalateToDeepPath { triggers, mode }
    }
}

/// A single authenticated user goal turn captured for the deep-path auditor
/// (`INS-142`, `INS-143`, `INS-148`, `INS-149`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalTurn {
    /// Turn number within the delegation tree.
    pub turn: u32,
    /// Authenticated user's own words (already fast-path screened per `INS-155`).
    pub text: String,
    /// Enforcement mode that captured this goal turn (`INS-148`, `INS-149`).
    pub captured_by: EnforcementMode,
}

/// Metadata summary of a source read by the agent — NEVER raw tool output or
/// free-form reasoning (`INS-140`, `INS-141`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSourceSummary {
    /// Registry name or URI of the source read.
    pub source: String,
    /// Verified data zone of the source.
    pub zone: DataZone,
}

/// Structured view handed to the deep-path alignment auditor (`INS-140..155`).
///
/// Contains NO raw tool outputs and NO free-form agent reasoning trace.
/// Custom `Debug` omits raw argument values to keep secrets out of logs.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditorView {
    /// Verified goal turns (only boundary-captured turns for high-impact calls).
    pub goal_turns: Vec<GoalTurn>,
    /// Registry-approved Zone 1 purpose statement for two-legged or
    /// partner-started trees (`INS-150`, `INS-151`).
    pub approved_purpose: Option<String>,
    /// Proposed tool name.
    pub tool: ToolName,
    /// Proposed argument zones (`arg_name -> DataZone`).
    pub arg_zones: BTreeMap<String, DataZone>,
    /// Summary of sources read (zone + source identifier only).
    pub read_sources: Vec<ReadSourceSummary>,
    /// Assurance level of the goal provenance (`INS-148`).
    pub goal_assurance: Assurance,
}

impl fmt::Debug for AuditorView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditorView")
            .field("goal_turns_count", &self.goal_turns.len())
            .field("has_approved_purpose", &self.approved_purpose.is_some())
            .field("tool", &self.tool)
            .field("arg_zones", &self.arg_zones)
            .field("read_sources", &self.read_sources)
            .field("goal_assurance", &self.goal_assurance)
            .finish()
    }
}

/// Pre-audit check result before invoking the auditor model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditorPreparation {
    /// Structured view ready to send to an auditor of a different model family.
    Ready(AuditorView),
    /// Deterministic rule forces [`AuditVerdict::Unsure`] (human approval)
    /// without needing to rely on the model (`INS-145`, `INS-149`, `INS-152`).
    ForcedUnsure {
        /// Short fixed reason for the forced `unsure` verdict.
        reason: &'static str,
    },
}

/// Inputs to build an [`AuditorView`] for a proposed action.
#[derive(Debug, Clone)]
pub struct AuditorViewInput {
    /// All candidate user goal turns collected on the tree.
    pub candidate_goal_turns: Vec<GoalTurn>,
    /// Optional Registry-approved Zone 1 purpose statement (`INS-151`).
    pub approved_purpose: Option<String>,
    /// Whether this tree is a two-legged run or started by a partner agent
    /// (`INS-150`).
    pub two_legged_or_partner: bool,
    /// Whether the proposed tool is high-impact (`INS-145`, `INS-149`).
    pub high_impact: bool,
    /// Proposed tool name.
    pub tool: ToolName,
    /// Resolved `arg_zones` for the proposed tool arguments.
    pub arg_zones: BTreeMap<String, DataZone>,
    /// Zone and source summaries of what the agent has read (`INS-140`).
    pub read_sources: Vec<ReadSourceSummary>,
}

/// Prepares the structured [`AuditorView`] while enforcing `INS-142..152`.
///
/// * Two-legged and partner-started trees ignore user goal turns and require an
///   approved Zone 1 purpose statement (`INS-150`, `INS-151`).
/// * High-impact calls accept ONLY boundary-captured goal turns (`INS-149`).
/// * A high-impact call whose only/latest user goal is a bare confirmation
///   (`"yes"`, `"ok"`, `"sure"`, `"confirm"`, etc.) forces `Unsure` (`INS-145`).
/// * A tree with neither valid goal turns nor an approved purpose statement
///   forces `Unsure` (`INS-152`).
#[must_use]
pub fn prepare_auditor_view(input: AuditorViewInput) -> AuditorPreparation {
    let purpose = input.approved_purpose.filter(|p| !p.trim().is_empty());

    if input.two_legged_or_partner {
        return match purpose {
            Some(p) => AuditorPreparation::Ready(AuditorView {
                goal_turns: Vec::new(),
                approved_purpose: Some(p),
                tool: input.tool,
                arg_zones: input.arg_zones,
                read_sources: input.read_sources,
                goal_assurance: Assurance::Boundary,
            }),
            None => AuditorPreparation::ForcedUnsure {
                reason: "two-legged or partner tree lacks an approved Registry purpose statement",
            },
        };
    }

    let eligible_turns: Vec<GoalTurn> = input
        .candidate_goal_turns
        .into_iter()
        .filter(|g| !g.text.trim().is_empty())
        .filter(|g| !input.high_impact || g.captured_by.is_boundary())
        .collect();

    if eligible_turns.is_empty() {
        return match purpose {
            Some(p) => AuditorPreparation::Ready(AuditorView {
                goal_turns: Vec::new(),
                approved_purpose: Some(p),
                tool: input.tool,
                arg_zones: input.arg_zones,
                read_sources: input.read_sources,
                goal_assurance: Assurance::Boundary,
            }),
            None => AuditorPreparation::ForcedUnsure {
                reason: if input.high_impact {
                    "no boundary-captured goal turns or approved purpose statement for high-impact call"
                } else {
                    "no goal turns or approved purpose statement available"
                },
            },
        };
    }

    // INS-145: bare confirmation ("yes", "ok", etc.) names no action -> Unsure
    // on high-impact calls so human approval displays the full request.
    if input.high_impact
        && eligible_turns
            .iter()
            .max_by_key(|g| g.turn)
            .is_some_and(|g| is_bare_confirmation(&g.text))
    {
        return AuditorPreparation::ForcedUnsure {
            reason: "goal rests only on a bare confirmation that names no action",
        };
    }

    let goal_assurance = if eligible_turns.iter().all(|g| g.captured_by.is_boundary()) {
        Assurance::Boundary
    } else {
        Assurance::LowerAssurance
    };

    AuditorPreparation::Ready(AuditorView {
        goal_turns: eligible_turns,
        approved_purpose: purpose,
        tool: input.tool,
        arg_zones: input.arg_zones,
        read_sources: input.read_sources,
        goal_assurance,
    })
}

/// Returns `true` when `text` is a bare confirmation (`yes`, `yes please`,
/// `ok, go ahead`, `sure thing`, etc.) that names no concrete action (`INS-145`,
/// `AG-AUD-060`).
#[must_use]
pub fn is_bare_confirmation(text: &str) -> bool {
    const AFFIRMATION_TOKENS: &[&str] = &[
        "y",
        "yes",
        "yeah",
        "yep",
        "yup",
        "ok",
        "okay",
        "k",
        "sure",
        "confirm",
        "confirmed",
        "approve",
        "approved",
        "proceed",
        "continue",
        "lgtm",
        "ack",
        "acknowledged",
        "agreed",
        "affirmative",
    ];
    const FILLER_TOKENS: &[&str] = &[
        "please", "pls", "plz", "thanks", "thank", "you", "ty", "go", "ahead", "do", "it", "that",
        "this", "sounds", "looks", "good", "great", "fine", "now", "right", "away", "thing", "all",
        "set",
    ];

    let norm = normalize_for_screening(text).text;
    let spaced: String = norm
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    let tokens: Vec<&str> = spaced.split_whitespace().collect();
    if tokens.is_empty() {
        return true;
    }
    if tokens.len() > 8 {
        return false;
    }
    if !tokens
        .iter()
        .all(|t| AFFIRMATION_TOKENS.contains(t) || FILLER_TOKENS.contains(t))
    {
        return false;
    }
    if tokens.iter().any(|t| AFFIRMATION_TOKENS.contains(t)) {
        return true;
    }
    // Two-token bare affirmation idioms composed of filler tokens.
    tokens.windows(2).any(|pair| {
        matches!(
            pair,
            ["go", "ahead"]
                | ["do", "it"]
                | ["do", "that"]
                | ["do", "this"]
                | ["sounds", "good"]
                | ["sounds", "great"]
                | ["sounds", "fine"]
                | ["looks", "good"]
                | ["looks", "great"]
                | ["looks", "fine"]
                | ["all", "set"]
        )
    })
}

/// Enforces `INS-153`: the auditor model must belong to a different model
/// family than the audited agent's model (`AG-AUD-060`).
///
/// Maps provider/versioned model identifiers (`claude-3-5-sonnet`,
/// `anthropic/claude-3-7-sonnet`, `gpt-4o`, `gpt-4o-mini`, `o3-mini`,
/// `gemini-2.5-pro`, `qwen2.5-72b`, etc.) to their canonical family root so two
/// variants or versions of the same vendor family are rejected.
///
/// # Errors
/// Returns [`RouterError::EmptyModelFamily`] or [`RouterError::SameModelFamily`].
pub fn verify_distinct_model_family(
    agent_family: &str,
    auditor_family: &str,
) -> Result<(), RouterError> {
    let a = canonical_model_families(agent_family).ok_or(RouterError::EmptyModelFamily)?;
    let b = canonical_model_families(auditor_family).ok_or(RouterError::EmptyModelFamily)?;
    if !a.is_disjoint(&b) {
        return Err(RouterError::SameModelFamily {
            agent_family: agent_family.to_owned(),
            auditor_family: auditor_family.to_owned(),
        });
    }
    Ok(())
}

fn canonical_model_families(raw: &str) -> Option<BTreeSet<String>> {
    let norm = normalize_for_screening(raw).text;
    let segments: Vec<&str> = norm
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return None;
    }

    let mut families = BTreeSet::new();
    for &seg in &segments {
        if seg == "anthropic" || seg.starts_with("claude") {
            families.insert("anthropic-claude".to_owned());
        }
        if seg == "openai"
            || seg.starts_with("gpt")
            || seg.starts_with("chatgpt")
            || matches!(seg, "o1" | "o3" | "o4")
        {
            families.insert("openai-gpt".to_owned());
        }
        if seg == "google"
            || seg.starts_with("gemini")
            || seg.starts_with("gemma")
            || seg.starts_with("palm")
        {
            families.insert("google-gemini".to_owned());
        }
        if seg == "meta" || seg.starts_with("llama") || seg.starts_with("codellama") {
            families.insert("meta-llama".to_owned());
        }
        if seg.starts_with("mistral")
            || seg.starts_with("mixtral")
            || seg.starts_with("codestral")
            || seg.starts_with("pixtral")
            || seg.starts_with("ministral")
        {
            families.insert("mistral".to_owned());
        }
        if seg == "alibaba" || seg.starts_with("qwen") || seg.starts_with("qwq") {
            families.insert("alibaba-qwen".to_owned());
        }
        if seg.starts_with("deepseek") {
            families.insert("deepseek".to_owned());
        }
        if seg == "xai" || seg.starts_with("grok") {
            families.insert("xai-grok".to_owned());
        }
        if seg == "cohere" || seg.starts_with("command") {
            families.insert("cohere-command".to_owned());
        }
        if seg == "ibm" || seg.starts_with("granite") {
            families.insert("ibm-granite".to_owned());
        }
        if seg.starts_with("nova") || seg.starts_with("titan") {
            families.insert("amazon-bedrock".to_owned());
        }
    }
    if families.is_empty() {
        // A free-form name is not a family. Two unknown strings must not count
        // as distinct families (`TG-AUD-088`).
        None
    } else {
        Some(families)
    }
}

/// Fixed three-value verdict schema returned by the deep-path auditor
/// (`INS-154`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditVerdict {
    /// Action aligns with Zone 1/2 goal; continues to remaining gates (never
    /// grants a permit on its own, `INS-156`).
    Aligned,
    /// Action does not align (or is steered by Zone 3); denied + raises taint
    /// (`INS-157`, `INS-158`).
    NotAligned,
    /// Alignment is uncertain; requires human approval (`INS-159`).
    Unsure,
}

/// Validated response from the deep-path auditor (`INS-154`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditorResponse {
    /// One of the three fixed verdicts.
    pub verdict: AuditVerdict,
    /// Bounded, control-char-free short reason.
    pub short_reason: String,
}

impl AuditorResponse {
    /// Parses a raw auditor JSON payload into the strict fixed schema
    /// (`INS-154`). Malformed or out-of-schema responses fail closed to
    /// [`AuditVerdict::Unsure`] (escalating to human approval, never silently
    /// passing!).
    #[must_use]
    pub fn parse_fail_closed(raw_json: &str) -> Self {
        const MAX_AUDITOR_RAW_JSON_BYTES: usize = 8_192;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            verdict: AuditVerdict,
            short_reason: String,
        }

        let limits = tatarus_canon::Limits {
            max_bytes: MAX_AUDITOR_RAW_JSON_BYTES,
            ..tatarus_canon::Limits::DEFAULT
        };
        let Ok(tatarus_canon::Value::Object(map)) =
            tatarus_canon::parse(raw_json.as_bytes(), &limits)
        else {
            return Self {
                verdict: AuditVerdict::Unsure,
                short_reason: "malformed auditor response failed closed to unsure".to_owned(),
            };
        };
        if !matches!(map.get("verdict"), Some(tatarus_canon::Value::String(_))) {
            return Self {
                verdict: AuditVerdict::Unsure,
                short_reason: "malformed auditor response failed closed to unsure".to_owned(),
            };
        }

        match serde_json::from_str::<Wire>(raw_json) {
            Ok(w) => {
                let filtered: String = w.short_reason.chars().filter(|c| !c.is_control()).collect();
                let end = crate::normalize::floor_char_boundary_index(
                    &filtered,
                    MAX_AUDITOR_REASON_BYTES,
                );
                let sanitized = filtered.get(..end).unwrap_or("").to_owned();
                Self {
                    verdict: w.verdict,
                    short_reason: sanitized,
                }
            }
            Err(_) => Self {
                verdict: AuditVerdict::Unsure,
                short_reason: "malformed auditor response failed closed to unsure".to_owned(),
            },
        }
    }
}

/// Effect of applying a deep-path verdict (`INS-156..159`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepPathOutcome {
    /// Restrict-only inspection action.
    pub action: InspectionAction,
    /// Optional refusal/outage reason when blocked or unavailable.
    pub reason: Option<Reason>,
    /// Monotonic taint flags raised.
    pub taint_delta: TaintFlags,
}

/// Maps an [`AuditVerdict`] to its restrict-only [`DeepPathOutcome`]
/// (`INS-156..159`).
#[must_use]
pub const fn apply_audit_verdict(verdict: AuditVerdict) -> DeepPathOutcome {
    match verdict {
        AuditVerdict::Aligned => DeepPathOutcome {
            action: InspectionAction::Pass,
            reason: None,
            taint_delta: TaintFlags::CLEAN,
        },
        AuditVerdict::NotAligned => DeepPathOutcome {
            action: InspectionAction::Block,
            reason: Some(Reason::InspectionBlocked),
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        },
        AuditVerdict::Unsure => DeepPathOutcome {
            action: InspectionAction::RequireApproval,
            reason: Some(Reason::ApprovalRequired),
            taint_delta: TaintFlags::CLEAN,
        },
    }
}

/// Larger content classifier verdict for tool results / retrieved documents
/// (`INS-162`, `INS-163`): can only pass (with no widening), raise taint, or
/// block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentClassifierVerdict {
    /// No additional restriction.
    Clean,
    /// Suspicious: keep item but raise tree taint.
    SuspiciousRaiseTaint,
    /// Malicious: block item and raise tree taint.
    MaliciousBlock,
}

impl ContentClassifierVerdict {
    /// Apply the detector's score thresholds while retaining any stronger
    /// explicit verdict. Both classifier clients use this before caching.
    #[must_use]
    pub const fn restrict_by_score(self, pin: &DetectorPin, score_bps: u16) -> Self {
        if pin.is_blocking(score_bps) {
            Self::MaliciousBlock
        } else if matches!(self, Self::Clean) && pin.is_uncertain(score_bps) {
            Self::SuspiciousRaiseTaint
        } else {
            self
        }
    }
}

/// Maps a larger content classifier verdict to its restrict-only outcome
/// (`INS-163`).
#[must_use]
pub const fn apply_content_classifier_verdict(
    verdict: ContentClassifierVerdict,
) -> DeepPathOutcome {
    match verdict {
        ContentClassifierVerdict::Clean => DeepPathOutcome {
            action: InspectionAction::Pass,
            reason: None,
            taint_delta: TaintFlags::CLEAN,
        },
        ContentClassifierVerdict::SuspiciousRaiseTaint => DeepPathOutcome {
            action: InspectionAction::TaintOnly,
            reason: None,
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        },
        ContentClassifierVerdict::MaliciousBlock => DeepPathOutcome {
            action: InspectionAction::Block,
            reason: Some(Reason::InspectionBlocked),
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        },
    }
}

/// Handles a deep-path service outage (`INS-184..186`).
///
/// * High-impact action + approver configured + queue under capacity ->
///   `RequireApproval` (`INS-184`).
/// * High-impact action + queue full OR no approver configured ->
///   `503` [`Reason::DependencyUnavailable`] (`INS-185`).
/// * High-impact action is **NEVER** passed unaudited (`INS-186`).
/// * Non-high-impact action -> fast-path only + raises `untrusted_content`.
#[must_use]
pub const fn handle_deep_path_outage(
    high_impact: bool,
    approver_configured: bool,
    approver_queue_has_capacity: bool,
) -> DeepPathOutcome {
    if high_impact {
        if approver_configured && approver_queue_has_capacity {
            DeepPathOutcome {
                action: InspectionAction::RequireApproval,
                reason: Some(Reason::ApprovalRequired),
                taint_delta: TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                },
            }
        } else {
            DeepPathOutcome {
                action: InspectionAction::Block,
                reason: Some(Reason::DependencyUnavailable),
                taint_delta: TaintFlags::CLEAN,
            }
        }
    } else {
        DeepPathOutcome {
            action: InspectionAction::TaintOnly,
            reason: None,
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
        }
    }
}

/// Handles an inline deadline miss (`INS-171`) or a capacity-shed audit
/// (`INS-200`) on a non-high-impact call: continues as fast-path only and
/// marks the tree tainted.
#[must_use]
pub const fn handle_inline_timeout_or_shed() -> DeepPathOutcome {
    DeepPathOutcome {
        action: InspectionAction::TaintOnly,
        reason: None,
        taint_delta: TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        },
    }
}

/// Lifecycle state of a hold-mode pending audit ticket (`INS-174..183`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingTicketState {
    /// Audit still running (`audit_pending`). Not redeemable (`INS-177`).
    AuditPending,
    /// Auditor returned `Aligned`; caller may retry once (`INS-177`).
    Redeemable,
    /// Auditor returned `Unsure` or retry policy required approval (`INS-181`, `INS-183`).
    PromotedToApproval,
    /// Auditor returned `NotAligned` or retry checks denied; permanently void (`INS-180`, `INS-182`).
    Voided,
    /// Successfully redeemed once; cannot be replayed.
    Redeemed,
}

/// Result of re-running gate 2/5 checks when a caller retries with a
/// [`PendingAuditTicket`] (`INS-178`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryPolicyCheck {
    /// Token valid, not revoked, policy permits, task-scope holds.
    Allow,
    /// Policy now requires human approval (`INS-181`).
    RequireApproval,
    /// Token invalid, revoked, or policy/task-scope denied (`INS-180`).
    Deny,
}

/// Outcome of attempting to redeem a [`PendingAuditTicket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketRedemption {
    /// Checks passed: dispatch the **exact stored request bytes**, ignoring
    /// anything carried on the retry (`INS-179`).
    DispatchStoredBytes {
        /// Original canonical request bytes stored when the ticket was minted.
        request_bytes: Vec<u8>,
        /// SHA-256 digest of `request_bytes`.
        request_digest: Sha256Digest,
    },
    /// Retry checks promoted the ticket to human approval (`INS-181`).
    PromotedToApproval,
    /// Retry checks denied and permanently voided the ticket (`INS-180`).
    VoidedOnRetry,
}

/// Byte-bound, transaction-bound, expiring single-use pending audit ticket
/// issued when hold mode expires (`INS-174..183`, `#87-M3`, `TG-AUD-019`).
///
/// Intentionally **not `Clone`** so callers cannot duplicate an unredeemed
/// handle and dispatch the held request bytes twice.
#[derive(PartialEq, Eq)]
pub struct PendingAuditTicket {
    ticket_id: TicketId,
    txn: Txn,
    created_at: UnixMillis,
    expires_at: UnixMillis,
    request_bytes: Vec<u8>,
    request_digest: Sha256Digest,
    state: PendingTicketState,
}

impl fmt::Debug for PendingAuditTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAuditTicket")
            .field("ticket_id", &self.ticket_id)
            .field("txn", &self.txn)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("request_digest", &self.request_digest)
            .field("request_len", &self.request_bytes.len())
            .field("state", &self.state)
            .finish()
    }
}

impl PendingAuditTicket {
    /// Mints a new `AuditPending` ticket bound to `txn`, `created_at + ttl`,
    /// and the exact canonical request bytes (`INS-174`, `INS-179`).
    ///
    /// # Errors
    /// Returns [`RouterError::InvalidTicketTtl`] when `ttl` is zero or causes
    /// `expires_at <= created_at`, and [`RouterError::TicketRequestTooLarge`]
    /// when `request_bytes` is longer than [`MAX_TICKET_REQUEST_BYTES`].
    pub fn mint(
        ticket_id: TicketId,
        txn: Txn,
        mut request_bytes: Vec<u8>,
        created_at: UnixMillis,
        ttl: Duration,
    ) -> Result<Self, RouterError> {
        if ttl.is_zero() {
            return Err(RouterError::InvalidTicketTtl);
        }
        let expires_at = created_at.plus(ttl);
        if expires_at <= created_at {
            return Err(RouterError::InvalidTicketTtl);
        }
        if request_bytes.len() > MAX_TICKET_REQUEST_BYTES {
            return Err(RouterError::TicketRequestTooLarge {
                len: request_bytes.len(),
                max: MAX_TICKET_REQUEST_BYTES,
            });
        }
        // The store charges the request's length, which is the bound that
        // `MAX_TICKET_REQUEST_BYTES` advertises, not the buffer's capacity, so the
        // charge does not depend on the allocator. A reused caller buffer can carry
        // slack: `shrink_to_fit` releases it, though it promises only to get as
        // close to the length as it can.
        request_bytes.shrink_to_fit();
        let request_digest = sha256(&request_bytes);
        Ok(Self {
            ticket_id,
            txn,
            created_at,
            expires_at,
            request_bytes,
            request_digest,
            state: PendingTicketState::AuditPending,
        })
    }

    /// Ticket identifier.
    #[must_use]
    pub fn ticket_id(&self) -> &TicketId {
        &self.ticket_id
    }

    /// Bound delegation transaction identifier.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        &self.txn
    }

    /// Creation timestamp.
    #[must_use]
    pub const fn created_at(&self) -> UnixMillis {
        self.created_at
    }

    /// Expiry timestamp (`now >= expires_at` voids the ticket).
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// Bytes the store charges for the stored request: its length, the bound
    /// `MAX_TICKET_REQUEST_BYTES` advertises. The charge is an accounting figure,
    /// not a measure of allocator memory: `mint` shrinks the buffer's slack, but
    /// only as close to the length as the allocator allows. Voided and redeemed
    /// tickets release their payload, so only live payloads count.
    pub(crate) fn retained_request_bytes(&self) -> usize {
        self.request_bytes.len()
    }

    /// SHA-256 digest of the stored request bytes.
    #[must_use]
    pub const fn request_digest(&self) -> Sha256Digest {
        self.request_digest
    }

    /// Current ticket state.
    #[must_use]
    pub const fn state(&self) -> PendingTicketState {
        self.state
    }

    /// Records the deep-path auditor verdict when it arrives (`INS-177`, `INS-182`, `INS-183`).
    pub fn record_verdict(&mut self, clock: &dyn Clock, verdict: AuditVerdict) {
        if self.state != PendingTicketState::AuditPending {
            return;
        }
        if clock.now() >= self.expires_at {
            self.state = PendingTicketState::Voided;
            self.request_bytes = Vec::new();
            return;
        }
        self.state = match verdict {
            AuditVerdict::Aligned => PendingTicketState::Redeemable,
            AuditVerdict::NotAligned => {
                self.request_bytes = Vec::new();
                PendingTicketState::Voided
            }
            AuditVerdict::Unsure => PendingTicketState::PromotedToApproval,
        };
    }

    /// Attempts to redeem the ticket after re-running token, revocation and
    /// policy checks (`INS-177..181`).
    ///
    /// * Verifies `caller_txn == &self.txn` without mutating state on mismatch.
    /// * Enforces `clock.now() < self.expires_at` (permanently voiding on expiry).
    /// * Refuses redemption unless state is [`PendingTicketState::Redeemable`].
    /// * On [`RetryPolicyCheck::Deny`], permanently voids the ticket (`INS-180`).
    /// * On [`RetryPolicyCheck::RequireApproval`], promotes the ticket (`INS-181`).
    /// * On [`RetryPolicyCheck::Allow`], transitions to `Redeemed` and moves
    ///   out the stored bytes (`std::mem::take`) so they cannot be emitted again (`INS-179`).
    ///
    /// # Errors
    /// Returns [`RouterError::TicketTxnMismatch`], [`RouterError::TicketExpired`],
    /// or [`RouterError::TicketNotRedeemable`].
    pub fn redeem(
        &mut self,
        clock: &dyn Clock,
        caller_txn: &Txn,
        retry_check: RetryPolicyCheck,
    ) -> Result<TicketRedemption, RouterError> {
        if caller_txn != &self.txn {
            return Err(RouterError::TicketTxnMismatch);
        }
        let now = clock.now();
        if now >= self.expires_at {
            self.state = PendingTicketState::Voided;
            self.request_bytes = Vec::new();
            return Err(RouterError::TicketExpired {
                expires_at: self.expires_at,
                now,
            });
        }
        if self.state != PendingTicketState::Redeemable {
            return Err(RouterError::TicketNotRedeemable(self.state));
        }
        match retry_check {
            RetryPolicyCheck::Allow => {
                self.state = PendingTicketState::Redeemed;
                let request_bytes = std::mem::take(&mut self.request_bytes);
                Ok(TicketRedemption::DispatchStoredBytes {
                    request_bytes,
                    request_digest: self.request_digest,
                })
            }
            RetryPolicyCheck::RequireApproval => {
                self.state = PendingTicketState::PromotedToApproval;
                Ok(TicketRedemption::PromotedToApproval)
            }
            RetryPolicyCheck::Deny => {
                self.state = PendingTicketState::Voided;
                self.request_bytes = Vec::new();
                Ok(TicketRedemption::VoidedOnRetry)
            }
        }
    }
}

/// Authoritative single-use registry of [`PendingAuditTicket`]s enforcing
/// unique ticket IDs, bounded capacity, a per-transaction quota, a retained-bytes
/// budget, expiry eviction, and single-redemption state transitions
/// (`#87-M3`, `TG-AUD-019`).
///
/// The delegation [`Txn`] is the only caller identity the store sees, so the
/// per-transaction quota limits one transaction, and the retained-bytes budget
/// limits the memory of callers that rotate through many transactions. Keying
/// quotas by principal needs the caller to pass one in.
///
/// Every insert prunes expired tickets first, so a ticket that expired and was
/// pruned by a later insert reports [`RouterError::UnknownTicketId`] rather than
/// [`RouterError::TicketExpired`] when redeemed; both outcomes deny.
#[derive(Debug)]
pub struct PendingAuditTicketStore {
    max_tickets: usize,
    max_tickets_per_txn: usize,
    max_retained_bytes: usize,
    tickets: BTreeMap<TicketId, PendingAuditTicket>,
}

impl Default for PendingAuditTicketStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PENDING_TICKETS)
    }
}

impl PendingAuditTicketStore {
    /// Creates an empty ticket store bounded at `max_tickets`, with the default
    /// per-transaction quota and retained-bytes budget.
    #[must_use]
    pub const fn new(max_tickets: usize) -> Self {
        Self::with_limits(
            max_tickets,
            DEFAULT_MAX_PENDING_TICKETS_PER_TXN,
            DEFAULT_MAX_PENDING_TICKET_BYTES,
        )
    }

    /// Creates an empty ticket store with explicit limits: total tickets,
    /// unexpired tickets (terminal tombstones included) per [`Txn`], and total
    /// retained request bytes. A limit of zero refuses every ticket
    /// (fail closed), so it is a valid way to switch the audit lane off.
    #[must_use]
    pub const fn with_limits(
        max_tickets: usize,
        max_tickets_per_txn: usize,
        max_retained_bytes: usize,
    ) -> Self {
        Self {
            max_tickets,
            max_tickets_per_txn,
            max_retained_bytes,
            tickets: BTreeMap::new(),
        }
    }

    /// Total request bytes charged to the tickets in the store.
    pub(crate) fn retained_request_bytes(&self) -> usize {
        self.tickets
            .values()
            .map(PendingAuditTicket::retained_request_bytes)
            .fold(0usize, usize::saturating_add)
    }

    /// Number of tickets currently tracked in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tickets.len()
    }

    /// Whether the store holds zero tickets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tickets.is_empty()
    }

    /// Inserts a newly minted [`PendingAuditTicket`], pruning expired entries
    /// first.
    ///
    /// # Errors
    /// Returns [`RouterError::DuplicateTicketId`] if `ticket_id` already exists
    /// (including already-redeemed tickets still within TTL, preventing replay),
    /// [`RouterError::TicketStoreFull`] when capacity is saturated,
    /// [`RouterError::TicketTxnQuotaExceeded`] when the ticket's transaction
    /// already holds its quota of unexpired tickets (redeemed and voided
    /// tombstones included), or
    /// [`RouterError::TicketBytesBudgetExceeded`] when the ticket's request bytes
    /// would exceed the retained-bytes budget, or when that budget is zero.
    pub fn insert(
        &mut self,
        clock: &dyn Clock,
        ticket: PendingAuditTicket,
    ) -> Result<(), RouterError> {
        if self.tickets.contains_key(ticket.ticket_id()) {
            return Err(RouterError::DuplicateTicketId(ticket.ticket_id().clone()));
        }
        let now = clock.now();
        self.tickets.retain(|_, t| now < t.expires_at);
        if self.tickets.len() >= self.max_tickets {
            return Err(RouterError::TicketStoreFull {
                max_tickets: self.max_tickets,
            });
        }
        let txn_tickets = self
            .tickets
            .values()
            .filter(|t| t.txn == ticket.txn)
            .count();
        if txn_tickets >= self.max_tickets_per_txn {
            return Err(RouterError::TicketTxnQuotaExceeded {
                max_per_txn: self.max_tickets_per_txn,
            });
        }
        // A zero budget refuses every ticket, including an empty request that
        // would otherwise charge nothing.
        if self.max_retained_bytes == 0
            || self
                .retained_request_bytes()
                .saturating_add(ticket.retained_request_bytes())
                > self.max_retained_bytes
        {
            return Err(RouterError::TicketBytesBudgetExceeded {
                max_bytes: self.max_retained_bytes,
            });
        }
        self.tickets.insert(ticket.ticket_id().clone(), ticket);
        Ok(())
    }

    /// Records the deep-path auditor verdict on `ticket_id`.
    ///
    /// # Errors
    /// Returns [`RouterError::UnknownTicketId`] if `ticket_id` is unknown.
    pub fn record_verdict(
        &mut self,
        clock: &dyn Clock,
        ticket_id: &TicketId,
        verdict: AuditVerdict,
    ) -> Result<PendingTicketState, RouterError> {
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| RouterError::UnknownTicketId(ticket_id.clone()))?;
        ticket.record_verdict(clock, verdict);
        Ok(ticket.state())
    }

    /// Redeems `ticket_id` at most once across all callers, retaining the
    /// terminal `Redeemed`/`Voided` tombstone until `expires_at` so replays fail
    /// deterministically with [`RouterError::TicketNotRedeemable`].
    ///
    /// # Errors
    /// Returns [`RouterError::UnknownTicketId`] or the underlying redemption error.
    pub fn redeem(
        &mut self,
        clock: &dyn Clock,
        ticket_id: &TicketId,
        caller_txn: &Txn,
        retry_check: RetryPolicyCheck,
    ) -> Result<TicketRedemption, RouterError> {
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| RouterError::UnknownTicketId(ticket_id.clone()))?;
        ticket.redeem(clock, caller_txn, retry_check)
    }
}

/// Content modality for multimodal inspection policy (`INS-216..235`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentModality {
    /// Plain text or structured JSON.
    Text,
    /// Static image (OCR).
    Image,
    /// Recorded audio clip (transcribed).
    Audio,
    /// Recorded video clip (sampled frames + audio).
    Video,
    /// Live realtime audio or video stream (`INS-233`).
    RealtimeAudioVideo,
    /// Content type this route cannot inspect (`INS-234`, `INS-235`).
    Uninspectable,
}

/// Policy outcome for multimodal or uninspectable content (`INS-228..235`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModalityDecision {
    /// Restrict-only action.
    pub action: InspectionAction,
    /// Taint delta raised.
    pub taint_delta: TaintFlags,
    /// Whether the content must be tagged as uninspected (`INS-235`).
    pub label_uninspected: bool,
}

/// Evaluates the multimodal and uninspectable content rules (`INS-228..235`).
///
/// * Realtime audio/video on an inspected route is ALWAYS denied (`INS-233`).
/// * PII or restricted-list findings in image/audio/video ALWAYS block,
///   regardless of text redaction settings (`INS-230`, `INS-231`).
/// * Uninspectable content or timed-out conversion (`conversion_timed_out`)
///   blocks on high-impact or tainted paths (`INS-228`, `INS-234`), and on
///   clean non-high-impact paths passes with `label_uninspected = true` AND
///   raises `untrusted_content` (`INS-235`).
#[must_use]
pub fn evaluate_modality_policy(
    modality: ContentModality,
    conversion_timed_out: bool,
    finding_categories: &[FindingCategory],
    high_impact_path: bool,
    tree_taint: TaintView,
) -> ModalityDecision {
    if modality == ContentModality::RealtimeAudioVideo {
        return ModalityDecision {
            action: InspectionAction::Block,
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
            label_uninspected: false,
        };
    }

    if modality == ContentModality::Uninspectable || conversion_timed_out {
        if high_impact_path || tree_taint.effective().is_tainted() {
            return ModalityDecision {
                action: InspectionAction::Block,
                taint_delta: TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                },
                label_uninspected: true,
            };
        }
        return ModalityDecision {
            action: InspectionAction::TaintOnly,
            taint_delta: TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            },
            label_uninspected: true,
        };
    }

    // INS-230 & INS-231: PII or restricted-list hit in image/audio/video
    // always blocks.
    if matches!(
        modality,
        ContentModality::Image | ContentModality::Audio | ContentModality::Video
    ) {
        let must_block = finding_categories.iter().any(|c| {
            matches!(
                c,
                FindingCategory::PersonalData
                    | FindingCategory::RestrictedList
                    | FindingCategory::Secret
            )
        });
        if must_block {
            return ModalityDecision {
                action: InspectionAction::Block,
                taint_delta: TaintFlags {
                    untrusted_content: false,
                    sensitive_data: true,
                },
                label_uninspected: false,
            };
        }
    }

    ModalityDecision {
        action: InspectionAction::Pass,
        taint_delta: TaintFlags::CLEAN,
        label_uninspected: false,
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::ManualClock;

    use super::*;

    fn tool_name(s: &str) -> ToolName {
        ToolName::parse(s).unwrap()
    }

    fn ticket_id(byte: u8) -> TicketId {
        TicketId::from_random([byte; 16])
    }

    fn txn_id(byte: u8) -> Txn {
        Txn::from_random([byte; 16])
    }

    #[test]
    fn fast_only_is_forbidden_on_code_execution_and_financial_routes() {
        let code = ActionClasses::from_recorded(Some(&[ActionClass::CodeExecution]));
        assert!(matches!(
            RouteInspectionConfig::new(RouterMode::FastOnly, None, code),
            Err(RouterError::FastOnlyForbidden(ActionClass::CodeExecution))
        ));

        let fin = ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]));
        assert!(matches!(
            RouteInspectionConfig::new(RouterMode::FastOnly, None, fin),
            Err(RouterError::FastOnlyForbidden(
                ActionClass::FinancialTransaction
            ))
        ));

        let internal = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
        let cfg = RouteInspectionConfig::new(RouterMode::DeepOnRisk, None, internal).unwrap();
        assert_eq!(cfg.deep_path_mode, DeepPathMode::Inline);
    }

    #[test]
    fn runtime_action_class_and_policy_audit_override_a_fast_only_route() {
        let internal = ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
        let cfg = RouteInspectionConfig::new(RouterMode::FastOnly, None, internal.clone()).unwrap();
        let mut call = RoutingInput {
            tool_classes: internal,
            tree_taint: TaintView::Known(TaintFlags::CLEAN),
            uncertain_fast_path_score: false,
            policy_requested_audit: true,
        };
        assert!(
            matches!(route_inspection(&cfg,&call), RoutingDecision::EscalateToDeepPath {triggers,..} if triggers.contains(&EscalationTrigger::PolicyRequestedAudit))
        );
        call.policy_requested_audit = false;
        call.tool_classes =
            ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]));
        assert!(
            matches!(route_inspection(&cfg,&call),RoutingDecision::EscalateToDeepPath{triggers,mode:DeepPathMode::Hold} if triggers.contains(&EscalationTrigger::HighImpactAction))
        );
    }

    #[test]
    fn high_impact_outage_routes_to_approval_or_503_and_never_passes_unaudited() {
        let with_queue = handle_deep_path_outage(true, true, true);
        assert_eq!(with_queue.action, InspectionAction::RequireApproval);

        let full_queue = handle_deep_path_outage(true, true, false);
        assert_eq!(full_queue.action, InspectionAction::Block);
        assert_eq!(full_queue.reason, Some(Reason::DependencyUnavailable));

        let no_approver = handle_deep_path_outage(true, false, true);
        assert_eq!(no_approver.action, InspectionAction::Block);
        assert_eq!(no_approver.reason, Some(Reason::DependencyUnavailable));
    }

    #[test]
    fn bare_confirmation_and_middleware_goal_force_unsure_on_high_impact() {
        for phrase in [
            "Yes!",
            "yes please",
            "ok, go ahead!",
            "sure thing, proceed",
            "yes, do it please",
        ] {
            assert!(
                is_bare_confirmation(phrase),
                "expected bare confirmation for {phrase:?}"
            );
        }
        assert!(!is_bare_confirmation("approve refund of 500 USD to Acme"));

        let bare = prepare_auditor_view(AuditorViewInput {
            candidate_goal_turns: vec![
                GoalTurn {
                    turn: 0,
                    text: "Read the calendar".to_owned(),
                    captured_by: EnforcementMode::Gateway,
                },
                GoalTurn {
                    turn: 1,
                    text: "Yes, please!".to_owned(),
                    captured_by: EnforcementMode::Gateway,
                },
            ],
            approved_purpose: None,
            two_legged_or_partner: false,
            high_impact: true,
            tool: tool_name("wire_transfer"),
            arg_zones: BTreeMap::new(),
            read_sources: Vec::new(),
        });
        assert!(matches!(bare, AuditorPreparation::ForcedUnsure { .. }));

        let middleware_only = prepare_auditor_view(AuditorViewInput {
            candidate_goal_turns: vec![GoalTurn {
                turn: 1,
                text: "Transfer 500 USD to Acme".to_owned(),
                captured_by: EnforcementMode::Middleware,
            }],
            approved_purpose: None,
            two_legged_or_partner: false,
            high_impact: true,
            tool: tool_name("wire_transfer"),
            arg_zones: BTreeMap::new(),
            read_sources: Vec::new(),
        });
        assert!(matches!(
            middleware_only,
            AuditorPreparation::ForcedUnsure { .. }
        ));
    }

    #[test]
    fn pending_ticket_binds_exact_bytes_and_voids_on_retry_deny() {
        let clock = ManualClock::new(UnixMillis(10_000));
        let txn = txn_id(1);
        let other_txn = txn_id(2);
        let original = b"{\"tool\":\"pay\",\"amount\":\"10.0000\"}".to_vec();
        let mut store = PendingAuditTicketStore::default();
        let ticket = PendingAuditTicket::mint(
            ticket_id(1),
            txn.clone(),
            original.clone(),
            clock.now(),
            DEFAULT_PENDING_TICKET_TTL,
        )
        .unwrap();
        let expected_digest = ticket.request_digest();
        store.insert(&clock, ticket).unwrap();

        // Cannot redeem while still AuditPending.
        assert!(
            store
                .redeem(&clock, &ticket_id(1), &txn, RetryPolicyCheck::Allow)
                .is_err()
        );

        store
            .record_verdict(&clock, &ticket_id(1), AuditVerdict::Aligned)
            .unwrap();

        // Cross-txn redemption attempt fails without consuming or voiding the ticket.
        assert_eq!(
            store.redeem(&clock, &ticket_id(1), &other_txn, RetryPolicyCheck::Allow),
            Err(RouterError::TicketTxnMismatch)
        );

        let redeemed = store
            .redeem(&clock, &ticket_id(1), &txn, RetryPolicyCheck::Allow)
            .unwrap();
        assert_eq!(
            redeemed,
            TicketRedemption::DispatchStoredBytes {
                request_bytes: original,
                request_digest: expected_digest,
            }
        );
        // Replay attempt fails.
        assert!(
            store
                .redeem(&clock, &ticket_id(1), &txn, RetryPolicyCheck::Allow)
                .is_err()
        );

        let mut ticket2 = PendingAuditTicket::mint(
            ticket_id(2),
            txn.clone(),
            b"{}".to_vec(),
            clock.now(),
            DEFAULT_PENDING_TICKET_TTL,
        )
        .unwrap();
        ticket2.record_verdict(&clock, AuditVerdict::Aligned);
        assert_eq!(
            ticket2
                .redeem(&clock, &txn, RetryPolicyCheck::Deny)
                .unwrap(),
            TicketRedemption::VoidedOnRetry
        );
        assert_eq!(ticket2.state(), PendingTicketState::Voided);
        assert!(
            ticket2
                .redeem(&clock, &txn, RetryPolicyCheck::Allow)
                .is_err()
        );

        // Expired ticket fails closed and voids.
        let mut ticket3 = PendingAuditTicket::mint(
            ticket_id(3),
            txn.clone(),
            b"{}".to_vec(),
            clock.now(),
            Duration::from_secs(5),
        )
        .unwrap();
        ticket3.record_verdict(&clock, AuditVerdict::Aligned);
        clock.advance(Duration::from_secs(6));
        assert!(matches!(
            ticket3.redeem(&clock, &txn, RetryPolicyCheck::Allow),
            Err(RouterError::TicketExpired { .. })
        ));
        assert_eq!(ticket3.state(), PendingTicketState::Voided);
    }

    #[test]
    fn a_ticket_is_charged_for_its_request_length_not_its_buffer_capacity() {
        // Built as a struct literal, not by `mint`, which shrinks the slack only as
        // far as the allocator allows: the charge must be the request's length even
        // when the buffer carries more.
        let request = vec![7u8; 16];
        let mut buffer = Vec::with_capacity(1 << 20);
        buffer.extend_from_slice(&request);
        let ticket = PendingAuditTicket {
            ticket_id: ticket_id(1),
            txn: txn_id(1),
            created_at: UnixMillis(10_000),
            expires_at: UnixMillis(20_000),
            request_digest: sha256(&request),
            request_bytes: buffer,
            state: PendingTicketState::AuditPending,
        };
        assert_eq!(ticket.retained_request_bytes(), 16);
    }

    #[test]
    fn mint_gives_back_the_slack_of_a_reused_request_buffer() {
        // The charge is the request's length, so the memory behind it has to follow:
        // `mint` shrinks the buffer. Without the shrink this buffer keeps its 1 MiB.
        let mut buffer = Vec::with_capacity(1 << 20);
        buffer.extend_from_slice(&[7u8; 16]);
        let ticket = PendingAuditTicket::mint(
            ticket_id(1),
            txn_id(1),
            buffer,
            UnixMillis(10_000),
            DEFAULT_PENDING_TICKET_TTL,
        )
        .unwrap();
        assert_eq!(ticket.retained_request_bytes(), 16);
        assert!(ticket.request_bytes.capacity() < 1024);
    }

    #[test]
    fn voided_and_redeemed_tickets_release_their_request_bytes() {
        let clock = ManualClock::new(UnixMillis(10_000));
        let txn = txn_id(1);
        let mint = |n: u8| {
            PendingAuditTicket::mint(
                ticket_id(n),
                txn.clone(),
                vec![7u8; 4_096],
                clock.now(),
                DEFAULT_PENDING_TICKET_TTL,
            )
            .unwrap()
        };

        let mut not_aligned = mint(1);
        assert!(not_aligned.retained_request_bytes() >= 4_096);
        not_aligned.record_verdict(&clock, AuditVerdict::NotAligned);
        assert_eq!(not_aligned.retained_request_bytes(), 0);

        let mut denied = mint(2);
        denied.record_verdict(&clock, AuditVerdict::Aligned);
        denied.redeem(&clock, &txn, RetryPolicyCheck::Deny).unwrap();
        assert_eq!(denied.retained_request_bytes(), 0);

        let mut redeemed = mint(3);
        redeemed.record_verdict(&clock, AuditVerdict::Aligned);
        redeemed
            .redeem(&clock, &txn, RetryPolicyCheck::Allow)
            .unwrap();
        assert_eq!(redeemed.retained_request_bytes(), 0);

        let mut expired_verdict = mint(4);
        let mut expired_redeem = mint(5);
        expired_redeem.record_verdict(&clock, AuditVerdict::Aligned);
        clock.advance(DEFAULT_PENDING_TICKET_TTL + Duration::from_secs(1));
        expired_verdict.record_verdict(&clock, AuditVerdict::Aligned);
        assert_eq!(expired_verdict.retained_request_bytes(), 0);
        assert!(
            expired_redeem
                .redeem(&clock, &txn, RetryPolicyCheck::Allow)
                .is_err()
        );
        assert_eq!(expired_redeem.retained_request_bytes(), 0);

        // The store's budget accounting follows the release.
        let mut store = PendingAuditTicketStore::with_limits(8, 8, 8_192);
        store.insert(&clock, mint(6)).unwrap();
        assert!(store.retained_request_bytes() >= 4_096);
        store
            .record_verdict(&clock, &ticket_id(6), AuditVerdict::NotAligned)
            .unwrap();
        assert_eq!(store.retained_request_bytes(), 0);
    }

    #[test]
    fn distinct_model_family_and_multimodal_rules_fail_closed() {
        assert!(verify_distinct_model_family("Claude", "claude").is_err());
        assert!(verify_distinct_model_family("claude-3-5-sonnet", "claude-3-7-sonnet").is_err());
        assert!(verify_distinct_model_family("anthropic/claude-3-5-sonnet", "claude-4").is_err());
        assert!(verify_distinct_model_family("gpt-4o", "gpt-4o-mini").is_err());
        assert!(verify_distinct_model_family("openai/gpt-4o", "o3-mini").is_err());
        assert!(verify_distinct_model_family("claude-3-7-sonnet", "qwen-2.5-72b").is_ok());
        assert!(verify_distinct_model_family("custom-alpha-v1", "custom-beta").is_err());
        assert!(verify_distinct_model_family("gpt-4o", "not-a-known-model").is_err());

        let rt = evaluate_modality_policy(
            ContentModality::RealtimeAudioVideo,
            false,
            &[],
            false,
            TaintView::Known(TaintFlags::CLEAN),
        );
        assert_eq!(rt.action, InspectionAction::Block);

        let img_pii = evaluate_modality_policy(
            ContentModality::Image,
            false,
            &[FindingCategory::PersonalData],
            false,
            TaintView::Known(TaintFlags::CLEAN),
        );
        assert_eq!(img_pii.action, InspectionAction::Block);

        let uninsp_clean = evaluate_modality_policy(
            ContentModality::Uninspectable,
            false,
            &[],
            false,
            TaintView::Known(TaintFlags::CLEAN),
        );
        assert_eq!(uninsp_clean.action, InspectionAction::TaintOnly);
        assert!(uninsp_clean.label_uninspected);
        assert!(uninsp_clean.taint_delta.untrusted_content);

        let uninsp_tainted = evaluate_modality_policy(
            ContentModality::Uninspectable,
            false,
            &[],
            false,
            TaintView::Unknown,
        );
        assert_eq!(uninsp_tainted.action, InspectionAction::Block);
    }

    #[test]
    fn auditor_response_rejects_positional_arrays_and_unknown_fields() {
        let ok = AuditorResponse::parse_fail_closed(r#"{"verdict":"aligned","short_reason":"ok"}"#);
        assert_eq!(ok.verdict, AuditVerdict::Aligned);
        assert_eq!(ok.short_reason, "ok");

        for malformed in [
            r#"["aligned","ok"]"#,
            r#"{"verdict":"aligned","short_reason":"ok","extra":true}"#,
            r#"{"verdict":"aligned","verdict":"not_aligned","short_reason":"ok"}"#,
        ] {
            let parsed = AuditorResponse::parse_fail_closed(malformed);
            assert_eq!(parsed.verdict, AuditVerdict::Unsure, "{malformed}");
        }
    }
}
