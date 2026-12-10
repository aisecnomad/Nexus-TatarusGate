//! Content inspection and data-protection core of Nexus TatarusGate (gates 6 and 8).
//!
//! Content inspection consists of three layers ordered by rising cost —
//! spotlighting, the fast path and the deep path — plus the routing, data-zone,
//! processing-domain and streaming controls that bind them together. None of
//! these layers is the security boundary on its own (`INS-002`): only a
//! deterministic Cedar permit in `tatarus-policy` can allow an action. Every
//! verdict produced by this crate is **strictly restrict-only** (`INS-003`):
//! it can raise taint, require approval or block a call, and can never grant a
//! permit or weaken an existing restriction.
//!
//! # What is here
//!
//! | Module | Contents |
//! |---|---|
//! | [`normalize`] | Stealth-Unicode & confusable normalisation, bounded UTF-8-safe overlapping windows, identifier/URL/path canonicalisers |
//! | [`zones`] | Source-assigned data zones, cross-turn keyed-HMAC block provenance, pasted-content demotion and keyed `arg_zones` index |
//! | [`spotlight`] | Per-tree HMAC-SHA-256 cache-stable spotlighting, fixed-point anti-forgery stripping and authenticated idempotency |
//! | [`domains`] | Processing domains, default-deny routing matrix, failover & conversion-worker checks, information barriers and freshness-checked MNPI lists |
//! | [`fast_path`] | Pinned detector bundles, 15-minute TTL content-addressed window cache, deterministic linear-time secrets/PII/injection scanners and opt-in cloud-guardrail gating |
//! | [`router`] | Risk router, structured [`AuditorView`] without raw traces, distinct model-family check, byte-bound [`PendingAuditTicket`]s, outage rules and multimodal policy |
//! | [`capacity`] | Deep-path slots: reservation by reason, per-tenant reserved concurrency with reclaim, weighted fair queueing, admission control and the `audit_pending` share |
//! | [`deep_path`] | The inline and hold flows as one state machine over the scheduler and the ticket store, with the auditor behind a port of values |
//! | [`hosted`] | Provider-hosted tools: which leave with a model request, which are stripped, what the response that follows one owes, and the hold on the next tool call |
//! | [`streaming`] | 512-byte trailing prose hold-back window, cross-chunk Markdown/HTML link-exfiltration tracker and complete tool-call delta buffering |
//!
//! # Rules the crate keeps
//!
//! 1. **No ambient authority.** Nothing here reads a system clock, an
//!    environment variable, the filesystem or the network. Callers supply a
//!    [`tatarus_core::Clock`] and keys from `tatarus-crypto`.
//! 2. **All cryptography goes through `tatarus-crypto`.** Block provenance
//!    digests, argument-index hashes, spotlighting markers and cache digests
//!    use `tatarus_crypto::{hmac_sha256_fields, sha256, Secret, HmacKey}`.
//! 3. **No raw secrets or PII in findings or `Debug` output.** Findings carry
//!    categories, rule identifiers, fixed-point basis-point scores and byte
//!    offsets — never matched plaintext. Seeds and HMAC keys print `(redacted)`.
//! 4. **Restrict-only monotonicity.** [`InspectionAction::restrict`],
//!    [`tatarus_core::DataZone::combine`] and [`tatarus_core::TaintFlags::join`]
//!    only move in the more restrictive direction.
//!
//! # Where the specification leaves a choice
//!
//! Each reading below addresses an open question in the requirements register
//! (`docs/traceability/requirements/10-inspection.yaml`) and takes the
//! narrower, fail-closed option:
//!
//! - **`INS-Q3` (uncertain band bounds).** Each [`DetectorPin`] requires
//!   explicit, calibrated fixed-point basis-point bounds
//!   `0 < uncertain_low_bps < block_threshold_bps <= 10_000`; no built-in model
//!   default is assumed.
//! - **`INS-Q6` & `INS-Q7` (high-impact calls and hold mode).** Any call whose
//!   tool belongs to a high-impact action class always routes in
//!   [`DeepPathMode::Hold`], even on a route whose default is `Inline`, and
//!   never passes unaudited on an outage (`INS-186`).
//! - **`INS-Q9` (`Dictated` under `pastedContent: demote`).** Conservatively
//!   demoted to [`tatarus_core::DataZone::Zone3`] alongside `Pasted` and
//!   `Unknown` (unattested) blocks.
//! - **`INS-Q12` (which taint flag inspection events raise).** Zone 3 intake,
//!   demoted pastes, stealth obfuscation, injection hits, `NotAligned`
//!   verdicts, inline timeouts/sheds, uninspectable content and disallowed
//!   stream links raise `untrusted_content`. Secrets, PII and MNPI hits raise
//!   `sensitive_data`.
//! - **`INS-Q13` (spotlighting marker encoding).** HMAC-SHA-256 over framed
//!   `[domain, first_turn.to_be_bytes(), block_id]` truncated to 16 lowercase
//!   hex characters (64 bits), rendered as `«TG:<zone>:<tag>:START»` /
//!   `«TG:<zone>:<tag>:END»` (and `^TG:<tag>^` in datamarking mode). Marker
//!   stripping iterates to a fixed point so nested/split forgery cannot
//!   reassemble a sentinel.
//! - **`INS-Q14` (short values and low-entropy scalars).** The 8-character
//!   minimum is enforced in Unicode scalar values **both before and after
//!   normalisation**. Values with fewer than 3 distinct characters, common
//!   booleans/currencies, or short numbers padded with decimal zeroes are
//!   classified as low-entropy scalars.
//! - **`INS-Q16` (fully-mediated ephemeral exception ceiling).** An
//!   unattributed block on a fully-mediated [`WorkloadIsolation::Ephemeral`]
//!   workload takes `least_trusted_seen.combine(DataZone::Zone2)` — never
//!   [`tatarus_core::DataZone::Zone1`], so unattributed text can never acquire
//!   system-prompt authority.
//! - **`INS-Q17` (windows spanning block boundaries).** Callers key the
//!   [`WindowCache`] with `DataZone::combine` across all spanned blocks (the
//!   least trusted zone).
//! - **`INS-Q18` (malformed auditor output).** [`AuditorResponse::parse_fail_closed`]
//!   rejects unknown fields and maps any unparseable payload to
//!   [`AuditVerdict::Unsure`] (human approval), never `Aligned`.
//!
//! # What this crate does not do
//!
//! It does not execute GPU/ONNX classifier models (PIGuard, Granite Guardian,
//! Presidio NER), call external cloud guardrail APIs, run OCR/Whisper media
//! decoders, or evaluate Cedar policy (`tatarus-policy` does). Those run in
//! separate services or adapters and feed their verdicts into the restrict-only
//! types and state machines defined here.

pub mod capacity;
pub mod deep_path;
pub mod domains;
pub mod fast_path;
pub mod hosted;
pub mod normalize;
pub mod router;
pub mod spotlight;
pub mod streaming;
pub mod zones;

pub use capacity::{
    Admission, AuditId, AuditPhase, AuditReason, CapacityConfig, CapacityConfigError,
    CapacityError, CapacityEvent, DeepPathCapacity, PerReason, RefuseCause, Released, ShedCause,
    Submitted, TenantAuditStats, TenantShare,
};
pub use deep_path::{
    ApproverState, AuditCall, Begun, CallState, ContentItem, ContentVerdict, DeepPathService,
    Effect as DeepPathEffect, IssueError, TicketAnswer,
};
pub use domains::{
    BarrierSide, BarrierViolation, ComplianceList, ComplianceListError, ComplianceMatchOutcome,
    DataClass, DomainMatrix, DomainViolation, IsolationTier, ProcessingDomain, ProviderClass,
    RetentionPolicy, SurveillanceAlert, check_information_barrier,
};
pub use fast_path::{
    CachedWindowVerdict, CloudGuardrailConfig, CloudGuardrailProvider, DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_CACHE_TTL, DetectorPin, FastPathError, FastPathInput, FastPathResult, Finding,
    FindingCategory, GuardrailExtension, InspectionAction, MAX_SCORE_BPS, WindowCache,
    WindowCacheKey, iban_mod97_valid, luhn_valid, screen_fast_path,
};
pub use hosted::{
    ApprovalCause, ApprovalChoice, HOSTED_SOURCE_PREFIX, HoldTableFull, HostedDisposition,
    HostedHoldTable, HostedPlan, HostedPolicyAnswer, HostedRefusal, HostedResultDuty,
    HostedToolKind, HostedToolQuestion, HostedToolRecord, HostedToolResults, HostedUse,
    MAX_HOSTED_HOLDS, MAX_HOSTED_TOOLS_PER_REQUEST, NextToolCall, RequestedHostedTool, StripReason,
    StrippedTool,
};
pub use normalize::{
    DEFAULT_MAX_WINDOWS, DEFAULT_OVERLAP_BYTES, DEFAULT_WINDOW_BYTES, MAX_NORMALIZE_BYTES,
    NormalizationSignals, NormalizeError, NormalizedText, TextWindow, WindowConfig,
    has_stealth_chars, normalize_for_screening, normalize_identifier, normalize_path,
    normalize_url, sliding_windows,
};
pub use router::{
    AuditVerdict, AuditorPreparation, AuditorResponse, AuditorView, AuditorViewInput,
    ContentClassifierVerdict, ContentModality, DEFAULT_HOLD_DEADLINE, DEFAULT_INLINE_DEADLINE,
    DEFAULT_MAX_PENDING_TICKETS, DEFAULT_PENDING_TICKET_TTL, DeepPathMode, DeepPathOutcome,
    EscalationTrigger, GoalTurn, MAX_AUDITOR_REASON_BYTES, ModalityDecision, PendingAuditTicket,
    PendingAuditTicketStore, PendingTicketState, ReadSourceSummary, RetryPolicyCheck,
    RouteInspectionConfig, RouterError, RouterMode, RoutingDecision, RoutingInput,
    TicketRedemption, apply_audit_verdict, apply_content_classifier_verdict,
    evaluate_modality_policy, handle_deep_path_outage, handle_inline_timeout_or_shed,
    is_bare_confirmation, prepare_auditor_view, route_inspection, verify_distinct_model_family,
};
pub use spotlight::{
    SpotlightBlock, SpotlightOutput, SpotlightingMode, SpotlightingSeed, spotlight_block,
    strip_marker_shapes, system_prompt_instruction, tool_hook_session_context,
};
pub use streaming::{
    DEFAULT_HOLD_BACK_BYTES, DEFAULT_MAX_BUFFERED_RESPONSE_BYTES, DEFAULT_MAX_TOOL_CALL_BYTES,
    DEFAULT_POLICY_NOTICE, STREAM_SCAN_BATCH_BYTES, STREAM_SCAN_CREDIT_INITIAL_BYTES,
    STREAM_SCAN_WORK_PER_INPUT_BYTE, StreamAction, StreamFilter, StreamFilterConfig,
    StreamFindingKind, ToolCallDeltaBuffer, ToolDeltaError, scan_whole_tool_result,
};
pub use zones::{
    ArgZoneIndex, ArgZoneResolution, BlockAttribution, BlockOrigin, BlockProvenanceTracker,
    DEFAULT_MAX_INDEXED_IDENTIFIERS, DEFAULT_MAX_TRACKED_BLOCKS, InputMethod,
    MIN_TRUST_INHERITANCE_CHARS, PastedContentPolicy, UserBlockZone, ValueKind, WorkloadIsolation,
    apply_middleware_zone_hint, classify_uploaded_file, classify_user_block, is_low_entropy_scalar,
    keyed_arg_digest, zone_for_agent_message, zone_for_derived_media, zone_for_memory_entry,
    zone_for_mixed,
};
