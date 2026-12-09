//! Restrict-only External OPA Policy Advisor contract and composition with [`tatarus_policy`]
//! (`POL-009`, `POL-015`, `POL-018`, `POL-020`, `POL-023`, `POL-029..037`, `POL-043`, `POL-044`,
//! `POL-047`, `RMP-048`).
//!
//! # Structural Restrict-Only Guarantee
//!
//! [`ComposedDecision::Allow`] wraps [`tatarus_policy::Permit`], which has private fields
//! and no public constructor outside `tatarus-policy`. Because [`evaluate_with_advisor`]
//! returns immediately on [`tatarus_policy::Decision::Deny`] without consulting the advisor
//! (`POL-043`), and because an advisor `"allow"` (`AdvisorVerdict::NoObjection`) can never
//! manufacture a [`Permit`] or lift a Cedar [`tatarus_policy::Decision::RequireApproval`],
//! an external advisor can strictly narrow decisions (`Allow -> RequireApproval | Deny`,
//! `RequireApproval -> RequireApproval (superset) | Deny`) and can **never** widen them (`POL-020`, `POL-031`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::Deserialize;
use serde_json::{Value, json};
use tatarus_canon::{Limits, from_serde_json, parse_as, to_canonical_bytes};
use tatarus_core::{ActionClass, Effect, GroupName, Reason, RuleId, ScopeName};
use tatarus_policy::{
    ACTION_TOOLS_CALL, ACTION_TOOLS_LIST, ApproverCount, Approvers, CodeMode, Decision,
    DecisionInput, Hold, Permit, PolicyAction, PolicyStore, VerifiedApprovals, evaluate,
};

/// Schema identifier of an outbound advisor request JSON document (`POL-029`).
pub const ADVISOR_REQUEST_SCHEMA: &str = "tatarusgate/policy-advisor-request/v1";

/// Schema identifier of an inbound advisor response JSON document (`POL-030`).
pub const ADVISOR_RESPONSE_SCHEMA: &str = "tatarusgate/policy-advisor-response/v1";

/// Fixed deadline in milliseconds for a same-host advisor (`POL-033`: `5 ms`).
pub const SAME_HOST_DEADLINE_MS: u64 = 5;

/// Ceiling in milliseconds for a remote advisor (`POL-033`: `at most 50 ms`).
pub const MAX_REMOTE_DEADLINE_MS: u64 = 50;

/// Largest advisor HTTP/socket response body accepted (`64 KiB`).
pub const MAX_ADVISOR_RESPONSE_BYTES: usize = 64 * 1024;

const ADVISOR_LIMITS: Limits = Limits::new(MAX_ADVISOR_RESPONSE_BYTES, 32, 4_096);

/// Placement and deadline profile of an external policy advisor (`POL-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorPlacement {
    /// Co-located on the same host (`5 ms` deadline).
    SameHost,
    /// Reached over the network (`1..=50 ms` deadline).
    Remote {
        /// Configured deadline in milliseconds (`1..=50`).
        deadline_ms: u64,
    },
}

/// Why an [`AdvisorConfig`] was rejected (`POL-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdvisorConfigError {
    /// Remote advisor deadline was `0` or exceeded [`MAX_REMOTE_DEADLINE_MS`] (`50 ms`).
    #[error(
        "remote advisor deadline {configured_ms} ms must be within 1..={MAX_REMOTE_DEADLINE_MS} ms"
    )]
    DeadlineOutOfRange {
        /// Configured deadline in milliseconds.
        configured_ms: u64,
    },
}

/// Validated configuration for consulting an external OPA policy advisor (`POL-033`, `POL-034`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvisorConfig {
    placement: AdvisorPlacement,
    retry_after_secs: NonZeroU32,
}

impl AdvisorConfig {
    /// Same-host advisor configuration with the mandatory `5 ms` deadline (`POL-033`).
    #[must_use]
    pub const fn same_host(retry_after_secs: NonZeroU32) -> Self {
        Self {
            placement: AdvisorPlacement::SameHost,
            retry_after_secs,
        }
    }

    /// Remote advisor configuration with a validated `1..=50 ms` deadline (`POL-033`).
    ///
    /// # Errors
    /// Returns [`AdvisorConfigError::DeadlineOutOfRange`] when `deadline_ms == 0` or `deadline_ms > 50`.
    pub const fn remote(
        deadline_ms: u64,
        retry_after_secs: NonZeroU32,
    ) -> Result<Self, AdvisorConfigError> {
        if deadline_ms == 0 || deadline_ms > MAX_REMOTE_DEADLINE_MS {
            return Err(AdvisorConfigError::DeadlineOutOfRange {
                configured_ms: deadline_ms,
            });
        }
        Ok(Self {
            placement: AdvisorPlacement::Remote { deadline_ms },
            retry_after_secs,
        })
    }

    /// Placement profile (`SameHost` or `Remote`).
    #[must_use]
    pub const fn placement(&self) -> AdvisorPlacement {
        self.placement
    }

    /// Effective call deadline in milliseconds (`5` for same-host, `1..=50` for remote).
    #[must_use]
    pub const fn deadline_ms(&self) -> u64 {
        match self.placement {
            AdvisorPlacement::SameHost => SAME_HOST_DEADLINE_MS,
            AdvisorPlacement::Remote { deadline_ms } => deadline_ms,
        }
    }

    /// `Retry-After` header value in seconds sent with HTTP `503` on outage/timeout (`POL-018`, `POL-034`).
    #[must_use]
    pub const fn retry_after_secs(&self) -> NonZeroU32 {
        self.retry_after_secs
    }
}

/// Canonical request sent to the external policy advisor (`POL-029`), carrying every
/// field that [`tatarus_policy`] evaluates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorRequest {
    canonical_bytes: Vec<u8>,
}

impl AdvisorRequest {
    /// Builds the canonical RFC 8785 JSON [`AdvisorRequest`] from `input` (`POL-029`).
    ///
    /// # Errors
    /// Returns [`AdvisorFault::UnusableInput`] if `input` contains a binary float or
    /// exceeds canonical JSON limits.
    pub fn from_input(input: &DecisionInput) -> Result<Self, AdvisorFault> {
        if contains_float(&input.context.input) || contains_float(&input.context.arg_zones) {
            return Err(AdvisorFault::UnusableInput);
        }
        let context = &input.context;
        let tree = context.tree.effective();
        let doc = json!({
            "schema": ADVISOR_REQUEST_SCHEMA,
            "principal": {
                "id": input.principal.id.as_str(),
                "namespace": input.principal.id.namespace().map(|n| n.as_str().to_owned()),
                "trust_domain": input.principal.id.trust_domain(),
                "entry": input.principal.entry.as_str(),
                "trust_tier": input.principal.trust_tier.get(),
                "autonomy_level": input.principal.autonomy_level.as_number(),
            },
            "action": match input.action {
                PolicyAction::ToolsCall => ACTION_TOOLS_CALL,
                PolicyAction::ToolsList => ACTION_TOOLS_LIST,
            },
            "resource": {
                "namespace": input.resource.namespace.as_str(),
                "backend": input.resource.backend.as_str(),
                "name": input.resource.name.as_str(),
                "classes": input.resource.classes.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                "effect": input.resource.effect.as_str(),
                "high_impact": input.resource.classes.is_high_impact(),
                "server_trust_tier": input.resource.server_trust_tier.get(),
                "agentic": input.resource.agentic,
            },
            "context": {
                "sub": context.sub.as_str(),
                "sub_is_user": context.sub.as_user().is_some(),
                "scope": context.scope.iter().map(ScopeName::as_str).collect::<Vec<_>>(),
                "tree": {
                    "untrusted_content": tree.untrusted_content,
                    "sensitive_data": tree.sensitive_data,
                },
                "input": context.input,
                "arg_zones": context.arg_zones,
                "record_in_task_scope": context.record_in_task_scope,
                "mode": context.mode.as_str(),
                "boundary": context.mode.is_boundary(),
                "high_assurance": context.high_assurance,
                "hops_left": context.hops_left,
                "key_custody": context.key_custody.as_str(),
                "approved_rules": context.approved_rules.iter().map(RuleId::as_str).collect::<Vec<_>>(),
            },
        });

        let canon_val = from_serde_json(&doc).map_err(|_| AdvisorFault::UnusableInput)?;
        Ok(Self {
            canonical_bytes: to_canonical_bytes(&canon_val),
        })
    }

    /// Canonical RFC 8785 UTF-8 JSON bytes sent over the wire to the advisor.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }
}

fn contains_float(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Number(n) if n.is_f64() => return true,
            Value::Object(m) => stack.extend(m.values()),
            Value::Array(a) => stack.extend(a.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

/// Transport-level failure when consulting the external advisor (`POL-018`, `POL-034`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdvisorTransportError {
    /// Advisor did not answer within `deadline_ms` (`POL-034` -> HTTP `503`).
    #[error("advisor exceeded deadline ({elapsed_ms} ms)")]
    Timeout {
        /// Elapsed milliseconds when the timeout tripped.
        elapsed_ms: u64,
    },
    /// Advisor socket or remote endpoint could not be reached (`POL-018` -> HTTP `503`).
    #[error("advisor unreachable: {0}")]
    Unreachable(String),
}

/// Raw wire reply and measured latency returned by an [`AdvisorPort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorReply {
    /// Raw UTF-8 JSON body returned by the advisor.
    pub raw_body: Vec<u8>,
    /// Measured round-trip time in milliseconds, re-checked against [`AdvisorConfig::deadline_ms`].
    pub elapsed_ms: u64,
}

/// Sans-I/O port implemented by local-socket or mTLS HTTP OPA advisor clients.
pub trait AdvisorPort {
    /// Sends `request` to the external policy advisor under `deadline_ms`.
    ///
    /// # Errors
    /// Returns [`AdvisorTransportError`] on connection refusal, reset, or timeout.
    fn consult(
        &self,
        request: &AdvisorRequest,
        deadline_ms: u64,
    ) -> Result<AdvisorReply, AdvisorTransportError>;
}

/// One approval-hold requirement returned by an external advisor (`POL-036`, `POL-044`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorHoldSpec {
    /// Non-`platform` qualified rule identifier (`<namespace>::<name>`).
    pub rule: RuleId,
    /// Who may approve (`self` or `group` + `rota`).
    pub approvers: Approvers,
    /// Number of distinct approvers (`1` or `2`).
    pub approver_count: ApproverCount,
    /// Requested code mode (`compare` or `entry`; escalated by platform floor rules when needed).
    pub code_mode: CodeMode,
}

/// Parsed and validated answer from the external policy advisor (`POL-030`, `POL-031`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorVerdict {
    /// `"allow"` — advisor has no objection (`POL-031`; never mints a permit or lifts a Cedar hold).
    NoObjection,
    /// `"deny"` — advisor objects; request is denied (`POL-009`, `POL-023`).
    Deny {
        /// Optional advisor rule identifier recorded in the denial trace.
        rule: Option<RuleId>,
    },
    /// `"require_approval"` — advisor adds one or more named rule holds to `R` (`POL-036`, `POL-044`).
    RequireApproval(Vec<AdvisorHoldSpec>),
}

/// Why an advisor input or answer was unusable and maps to `Deny` with `Reason::PolicyError` (`POL-035`, `POL-036`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdvisorFault {
    /// Request input could not be canonicalized (`POL-016`).
    #[error("decision input has no canonical JSON representation")]
    UnusableInput,
    /// Response body was oversized, malformed JSON, unknown schema, or unknown `decision` (`POL-035`).
    #[error("unusable advisor response: {0}")]
    UnusableAnswer(String),
    /// `require_approval` omitted a rule name, used reserved `platform::`, or gave invalid approvers (`POL-036`).
    #[error("advisor require_approval missing or invalid rule/approvers: {0}")]
    MissingOrInvalidRule(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdvisorResponse {
    schema: String,
    decision: String,
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    holds: Option<Vec<RawAdvisorHold>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdvisorHold {
    rule: Option<String>,
    approvers: String,
    #[serde(default)]
    rota: Option<String>,
    #[serde(default)]
    approver_count: Option<u8>,
    #[serde(default)]
    code_mode: Option<String>,
}

/// Parses and validates an external advisor JSON response (`POL-030`, `POL-035`, `POL-036`).
///
/// # Errors
/// Returns [`AdvisorFault`] (which [`evaluate_with_advisor`] turns into `Deny` with
/// `Reason::PolicyError`, NEVER `503` and NEVER `Allow`) when the response does not
/// parse, names an unknown decision, or returns `require_approval` without valid rule(s).
pub fn parse_advisor_response(raw_bytes: &[u8]) -> Result<AdvisorVerdict, AdvisorFault> {
    if raw_bytes.len() > MAX_ADVISOR_RESPONSE_BYTES {
        return Err(AdvisorFault::UnusableAnswer(
            "advisor response exceeds maximum size".to_owned(),
        ));
    }
    let raw: RawAdvisorResponse = parse_as(raw_bytes, &ADVISOR_LIMITS)
        .map_err(|e| AdvisorFault::UnusableAnswer(e.to_string()))?;

    if raw.schema != ADVISOR_RESPONSE_SCHEMA {
        return Err(AdvisorFault::UnusableAnswer(
            "unexpected advisor response schema".to_owned(),
        ));
    }

    match raw.decision.as_str() {
        "allow" => {
            if raw.rule.is_some() || raw.holds.is_some() {
                return Err(AdvisorFault::UnusableAnswer(
                    "allow response must not carry rule or holds".to_owned(),
                ));
            }
            Ok(AdvisorVerdict::NoObjection)
        }
        "deny" => {
            if raw.holds.is_some() {
                return Err(AdvisorFault::UnusableAnswer(
                    "deny response must not carry holds".to_owned(),
                ));
            }
            let rule = match raw.rule {
                None => None,
                Some(r) => {
                    let parsed = RuleId::parse(&r).map_err(|_| {
                        AdvisorFault::UnusableAnswer("invalid rule id on deny".to_owned())
                    })?;
                    if parsed.owner() == RuleId::PLATFORM {
                        return Err(AdvisorFault::UnusableAnswer(
                            "advisor cannot impersonate platform:: rules".to_owned(),
                        ));
                    }
                    Some(parsed)
                }
            };
            Ok(AdvisorVerdict::Deny { rule })
        }
        "require_approval" => {
            if raw.rule.is_some() && raw.holds.is_none() {
                // `require_approval` without full hold spec is unusable unless `holds` is supplied;
                // if `holds` is missing altogether, reject per POL-036.
                return Err(AdvisorFault::MissingOrInvalidRule(
                    "require_approval must provide non-empty `holds` with rule and approvers",
                ));
            }
            let Some(raw_holds) = raw.holds else {
                return Err(AdvisorFault::MissingOrInvalidRule(
                    "require_approval omitted `holds`",
                ));
            };
            if raw_holds.is_empty() {
                return Err(AdvisorFault::MissingOrInvalidRule(
                    "require_approval `holds` list is empty",
                ));
            }
            let mut parsed_holds = Vec::with_capacity(raw_holds.len());
            let mut seen_rules = BTreeSet::new();
            for item in raw_holds {
                let Some(rule_str) = item.rule else {
                    return Err(AdvisorFault::MissingOrInvalidRule(
                        "require_approval hold omitted rule name",
                    ));
                };
                if rule_str.is_empty() {
                    return Err(AdvisorFault::MissingOrInvalidRule(
                        "require_approval hold has empty rule name",
                    ));
                }
                let rule = RuleId::parse(&rule_str).map_err(|_| {
                    AdvisorFault::MissingOrInvalidRule("require_approval rule name is invalid")
                })?;
                if rule.owner() == RuleId::PLATFORM {
                    return Err(AdvisorFault::MissingOrInvalidRule(
                        "advisor cannot name rules in reserved `platform` namespace",
                    ));
                }
                if !seen_rules.insert(rule.clone()) {
                    return Err(AdvisorFault::MissingOrInvalidRule(
                        "duplicate rule in advisor holds",
                    ));
                }

                let approver_count = match item.approver_count {
                    None | Some(1) => ApproverCount::One,
                    Some(2) => ApproverCount::Two,
                    Some(_) => {
                        return Err(AdvisorFault::MissingOrInvalidRule(
                            "approver_count must be 1 or 2",
                        ));
                    }
                };

                let approvers = if item.approvers == "self" {
                    if item.rota.is_some() || approver_count == ApproverCount::Two {
                        return Err(AdvisorFault::MissingOrInvalidRule(
                            "self approver cannot specify rota or approver_count 2",
                        ));
                    }
                    Approvers::SelfUser
                } else if let Some(group_str) = item.approvers.strip_prefix("group:") {
                    let group = GroupName::parse(group_str).map_err(|_| {
                        AdvisorFault::MissingOrInvalidRule("invalid approver group name")
                    })?;
                    let Some(rota_str) = item.rota else {
                        return Err(AdvisorFault::MissingOrInvalidRule(
                            "group approver must specify rota",
                        ));
                    };
                    let rota = GroupName::parse(&rota_str).map_err(|_| {
                        AdvisorFault::MissingOrInvalidRule("invalid approver rota name")
                    })?;
                    Approvers::Group { group, rota }
                } else {
                    return Err(AdvisorFault::MissingOrInvalidRule(
                        "approvers must be `self` or `group:<name>`",
                    ));
                };

                let stated_mode = match item.code_mode.as_deref() {
                    None | Some("compare") => CodeMode::Compare,
                    Some("entry") => CodeMode::Entry,
                    Some(_) => {
                        return Err(AdvisorFault::MissingOrInvalidRule(
                            "code_mode must be `compare` or `entry`",
                        ));
                    }
                };
                let code_mode = if approver_count == ApproverCount::Two {
                    CodeMode::Entry
                } else {
                    stated_mode
                };

                parsed_holds.push(AdvisorHoldSpec {
                    rule,
                    approvers,
                    approver_count,
                    code_mode,
                });
            }
            parsed_holds.sort_by(|a, b| a.rule.cmp(&b.rule));
            Ok(AdvisorVerdict::RequireApproval(parsed_holds))
        }
        _ => Err(AdvisorFault::UnusableAnswer(
            "advisor decision must be allow, deny, or require_approval".to_owned(),
        )),
    }
}

/// One required approval in the composed hold union `R` (`POL-044`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCall {
    /// Qualified rule identifier (`platform::*`, `<team>::*`, or `<advisor>::*`).
    pub rule: RuleId,
    /// Who may approve.
    pub approvers: Approvers,
    /// How many distinct approvers must sign.
    pub approver_count: ApproverCount,
    /// Effective code mode after platform-floor escalation (`APR-074..076`).
    pub code_mode: CodeMode,
}

impl HeldCall {
    fn from_cedar(hold: &Hold) -> Self {
        Self {
            rule: hold.rule().clone(),
            approvers: hold.approvers().clone(),
            approver_count: hold.approver_count(),
            code_mode: hold.code_mode(),
        }
    }

    fn from_advisor(spec: AdvisorHoldSpec, input: &DecisionInput) -> Self {
        let must_escalate = input
            .resource
            .classes
            .contains(ActionClass::FinancialTransaction)
            || input.resource.effect == Effect::Destructive
            || spec.approver_count == ApproverCount::Two;
        let code_mode = if must_escalate {
            CodeMode::Entry
        } else {
            spec.code_mode
        };
        Self {
            rule: spec.rule,
            approvers: spec.approvers,
            approver_count: spec.approver_count,
            code_mode,
        }
    }
}

/// Policy decision after composing Cedar (`floor` + `team`) with the optional External Policy Advisor.
#[derive(Debug, PartialEq, Eq)]
pub enum ComposedDecision {
    /// Request is allowed with an unforgeable [`Permit`] minted solely by [`tatarus_policy::evaluate`] (`POL-020`).
    Allow(Permit),
    /// Request is denied (`POL-015`, `POL-016`, `POL-035`, `POL-036`).
    Deny {
        /// Stable denial reason (`forbidden_by_policy`, `policy_error`, etc.).
        reason: Reason,
        /// Deciding rule identifier when known.
        deciding_rule: Option<RuleId>,
    },
    /// Request is held on the non-empty sorted union `R` of floor, team, and advisor holds (`POL-044`, `POL-047`).
    RequireApproval(Vec<HeldCall>),
}

/// Complete Engine + Advisor evaluation result distinguishing `503` outages (`POL-018`, `POL-034`)
/// from `403` policy decisions (`POL-035`, `POL-036`).
#[derive(Debug, PartialEq, Eq)]
pub enum ComposedOutcome {
    /// Definitive authorization decision (`Allow`, `Deny`, or `RequireApproval`).
    Decision(ComposedDecision),
    /// Advisor missed its deadline or was unreachable: return HTTP `503` with `Retry-After` (`POL-018`, `POL-034`).
    DependencyUnavailable {
        /// Always `503`.
        http_status: u16,
        /// `Retry-After` header value in seconds.
        retry_after_secs: NonZeroU32,
        /// Stable telemetry reason (`Reason::DependencyUnavailable`).
        reason: Reason,
    },
}

/// Evaluates `input` against `store` (Step 1 floor + Step 2 team) and, ONLY if Cedar did not
/// deny (`POL-043`), optionally consults the restrict-only External Policy Advisor (Step 3),
/// forms the union `R` of holds (Step 4, `POL-044`), and re-evaluates under assumed approvals
/// so nobody is asked in vain (Step 5, `POL-047`).
#[must_use]
pub fn evaluate_with_advisor<P: AdvisorPort>(
    store: &PolicyStore,
    input: &DecisionInput,
    advisor: Option<(&AdvisorConfig, &P)>,
) -> ComposedOutcome {
    // Steps 1 & 2: Cedar platform floor + team policies (`POL-038..042`).
    let cedar_decision = evaluate(store, input);

    // POL-043 & POL-031: A Cedar deny is final; the advisor is NEVER called and can NEVER lift it.
    let (cedar_permit, cedar_holds) = match cedar_decision {
        Decision::Deny(denial) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: denial.reason(),
                deciding_rule: denial.deciding_rule().cloned(),
            });
        }
        Decision::Allow(permit) => (Some(permit), Vec::new()),
        Decision::RequireApproval(holds) => {
            let list: Vec<HeldCall> = holds.iter().map(HeldCall::from_cedar).collect();
            (None, list)
        }
    };

    // POL-009: When no advisor is configured, return Cedar's result directly with zero network/socket calls.
    let Some((config, port)) = advisor else {
        return match cedar_permit {
            Some(permit) => ComposedOutcome::Decision(ComposedDecision::Allow(permit)),
            None => ComposedOutcome::Decision(ComposedDecision::RequireApproval(cedar_holds)),
        };
    };

    // Step 3: Consult the external advisor under its strict monotonic wall-clock deadline
    // (`POL-029`, `POL-033`, `POL-034`, `F105-5`, `AG-AUD-027`).
    let total_budget_ms = config.deadline_ms();
    let (verdict, step3_ms) = match consult_and_parse(total_budget_ms, port, input) {
        Ok(res) => res,
        Err(AdvisorCallFailure::Unavailable) => {
            return ComposedOutcome::DependencyUnavailable {
                http_status: 503,
                retry_after_secs: config.retry_after_secs(),
                reason: Reason::DependencyUnavailable,
            };
        }
        Err(AdvisorCallFailure::PolicyError) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyError,
                deciding_rule: None,
            });
        }
    };

    let (union_by_rule, pass1_advisor_specs): (
        BTreeMap<RuleId, HeldCall>,
        BTreeMap<RuleId, HeldCall>,
    ) = match verdict {
        AdvisorVerdict::Deny { rule } => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyDenied,
                deciding_rule: rule,
            });
        }
        AdvisorVerdict::NoObjection => match cedar_permit {
            Some(permit) => {
                if !permit.covers(input) {
                    return ComposedOutcome::Decision(ComposedDecision::Deny {
                        reason: Reason::PolicyError,
                        deciding_rule: None,
                    });
                }
                return ComposedOutcome::Decision(ComposedDecision::Allow(permit));
            }
            // Advisor `allow` means only "no objection" — it NEVER lifts Cedar holds!
            // Still proceed through Step 5 (`POL-047`) so an advisor that would deny once
            // those Cedar holds are satisfied denies immediately rather than asking in vain.
            None => {
                let mut map = BTreeMap::new();
                for ch in cedar_holds {
                    map.insert(ch.rule.clone(), ch);
                }
                (map, BTreeMap::new())
            }
        },
        AdvisorVerdict::RequireApproval(advisor_specs) => {
            let sub_is_user = input.context.sub.as_user().is_some();
            // Open question C-5, mirrored from `tatarus_policy::evaluate`: while the
            // tree's effective taint has `untrusted_content` set (an unknown record
            // counts as set), the user in `sub` is the user the content would
            // deceive, so an advisor hold that names the self user alone is refused
            // rather than asked of that user.
            let untrusted_content = input.context.tree.effective().untrusted_content;
            let mut union_map: BTreeMap<RuleId, HeldCall> = BTreeMap::new();
            let mut cedar_rules: BTreeSet<RuleId> = BTreeSet::new();
            for ch in cedar_holds {
                cedar_rules.insert(ch.rule.clone());
                union_map.insert(ch.rule.clone(), ch);
            }

            let mut seen_advisor: BTreeMap<RuleId, HeldCall> = BTreeMap::new();
            for spec in advisor_specs {
                // Reject rule-ID collision with any Cedar hold or duplicate advisor rule ID
                // even when pre-approved in `approved_rules` (`AG-AUD-027`).
                if cedar_rules.contains(&spec.rule) || seen_advisor.contains_key(&spec.rule) {
                    return ComposedOutcome::Decision(ComposedDecision::Deny {
                        reason: Reason::PolicyError,
                        deciding_rule: None,
                    });
                }
                if spec.approvers == Approvers::SelfUser && (!sub_is_user || untrusted_content) {
                    return ComposedOutcome::Decision(ComposedDecision::Deny {
                        reason: Reason::PolicyError,
                        deciding_rule: Some(spec.rule),
                    });
                }
                let already_approved = input.context.approved_rules.contains(&spec.rule);
                let held = HeldCall::from_advisor(spec, input);
                seen_advisor.insert(held.rule.clone(), held.clone());
                // POL-049: If a verified approval for `held.rule` is ALREADY in context,
                // that advisor hold is satisfied!
                if !already_approved {
                    union_map.insert(held.rule.clone(), held);
                }
            }

            if union_map.is_empty() {
                return match cedar_permit {
                    Some(permit) if permit.covers(input) => {
                        ComposedOutcome::Decision(ComposedDecision::Allow(permit))
                    }
                    _ => ComposedOutcome::Decision(ComposedDecision::Deny {
                        reason: Reason::PolicyError,
                        deciding_rule: None,
                    }),
                };
            }
            (union_map, seen_advisor)
        }
    };

    // Step 5 (`POL-047`): "Before opening an approval the Engine re-evaluates as if every
    // hold in R were satisfied. If the answer would still be a deny, deny at once."
    let mut simulated_set: BTreeSet<RuleId> =
        input.context.approved_rules.iter().cloned().collect();
    simulated_set.extend(union_by_rule.keys().cloned());

    let mut simulated_input = input.clone();
    simulated_input.context.approved_rules =
        VerifiedApprovals::from_verified_assertions(simulated_set);

    match evaluate(store, &simulated_input) {
        Decision::Allow(_) => {}
        Decision::Deny(denial) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: denial.reason(),
                deciding_rule: denial.deciding_rule().cloned(),
            });
        }
        Decision::RequireApproval(_) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyError,
                deciding_rule: None,
            });
        }
    }

    // Step 5 (`POL-047`, `AG-AUD-027`): Re-consult the external Advisor unconditionally
    // with `simulated_input` (even when Pass-1 Advisor returned `NoObjection` on a Cedar
    // hold) so an advisor deny or newly introduced hold under the post-approval state
    // fails closed before opening any human approval ticket.
    let remaining_budget_ms = match total_budget_ms.checked_sub(step3_ms) {
        Some(rem) if rem > 0 => rem,
        Some(_) | None => {
            return ComposedOutcome::DependencyUnavailable {
                http_status: 503,
                retry_after_secs: config.retry_after_secs(),
                reason: Reason::DependencyUnavailable,
            };
        }
    };

    match consult_and_parse(remaining_budget_ms, port, &simulated_input) {
        Ok((AdvisorVerdict::NoObjection, _)) => {}
        Ok((AdvisorVerdict::RequireApproval(rem), _)) => {
            // Acceptable ONLY if every remaining advisor hold was already returned on pass 1
            // with the EXACT same effective `HeldCall` spec (supporting stateless advisors that
            // don't inspect `approved_rules` themselves, while rejecting brand-new or strengthened
            // holds introduced on pass 2, `AG-AUD-027`).
            for spec in rem {
                let candidate_held = HeldCall::from_advisor(spec, input);
                if pass1_advisor_specs.get(&candidate_held.rule) != Some(&candidate_held) {
                    return ComposedOutcome::Decision(ComposedDecision::Deny {
                        reason: Reason::PolicyError,
                        deciding_rule: None,
                    });
                }
            }
        }
        Ok((AdvisorVerdict::Deny { rule }, _)) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyDenied,
                deciding_rule: rule,
            });
        }
        Err(AdvisorCallFailure::Unavailable) => {
            return ComposedOutcome::DependencyUnavailable {
                http_status: 503,
                retry_after_secs: config.retry_after_secs(),
                reason: Reason::DependencyUnavailable,
            };
        }
        Err(AdvisorCallFailure::PolicyError) => {
            return ComposedOutcome::Decision(ComposedDecision::Deny {
                reason: Reason::PolicyError,
                deciding_rule: None,
            });
        }
    }

    let union_holds: Vec<HeldCall> = union_by_rule.into_values().collect();
    ComposedOutcome::Decision(ComposedDecision::RequireApproval(union_holds))
}

enum AdvisorCallFailure {
    Unavailable,
    PolicyError,
}

fn consult_and_parse<P: AdvisorPort>(
    budget_ms: u64,
    port: &P,
    input: &DecisionInput,
) -> Result<(AdvisorVerdict, u64), AdvisorCallFailure> {
    let request = AdvisorRequest::from_input(input).map_err(|_| AdvisorCallFailure::PolicyError)?;
    let started = std::time::Instant::now();
    let reply = port
        .consult(&request, budget_ms)
        .map_err(|_| AdvisorCallFailure::Unavailable)?;
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let observed_ms = reply.elapsed_ms.max(wall_ms);
    if observed_ms > budget_ms {
        return Err(AdvisorCallFailure::Unavailable);
    }
    let verdict =
        parse_advisor_response(&reply.raw_body).map_err(|_| AdvisorCallFailure::PolicyError)?;
    Ok((verdict, observed_ms))
}
