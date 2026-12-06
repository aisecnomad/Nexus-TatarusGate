//! Restrict-only external policy advisor port and composition with Cedar
//! (`POL-009`, `POL-015`, `POL-018`, `POL-020`, `POL-023`, `POL-028..033`).
//!
//! # Security invariants
//!
//! 1. **No embedded Rego (`POL-028`):** this crate contains zero Rego engine
//!    dependencies. Rego runs ONLY in an external OPA service behind
//!    [`PolicyAdvisorPort`].
//! 2. **Only Cedar produces a [`Permit`] (`POL-020`, `POL-023`, `POL-031`):**
//!    [`ComposedDecision::Allow`] carries `tatarus_policy::Permit`, which can
//!    only be minted by `tatarus_policy::evaluate`. An advisor `Allow` means
//!    "no objection" and can NEVER turn a Cedar `Deny` into a permit.
//! 3. **Every evaluator must allow; any deny wins (`POL-015`):** if Cedar
//!    allows and the advisor denies, the final decision is `Deny`.
//! 4. **Strict deadlines and fail-closed `503` on outage (`POL-018`, `POL-033`):**
//!    local-host advisors have a 5 ms deadline; remote advisors have a deadline
//!    at most 50 ms. An unreachable or late advisor produces HTTP `503` with
//!    `Retry-After`. An unusable answer yields a `policy_error` denial (`POL-035`).

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tatarus_core::{
    ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody, Namespace,
    Reason, RuleId, ScopeName, SpiffeId, Subject, TaintFlags, ToolName, TrustTier,
};
use tatarus_policy::{Decision, DecisionInput, Denial, Holds, Permit, PolicyAction};
use thiserror::Error;

/// Fixed advisor contract version (`POL-029`).
pub const ADVISOR_CONTRACT_VERSION: u32 = 1;

/// Fixed deadline for an external policy advisor running on the same host
/// (`POL-033`): 5 ms.
pub const LOCAL_ADVISOR_DEADLINE: Duration = Duration::from_millis(5);

/// Maximum allowed deadline for a remote external policy advisor (`POL-033`):
/// 50 ms.
pub const MAX_REMOTE_ADVISOR_DEADLINE: Duration = Duration::from_millis(50);

/// Default `Retry-After` delay (seconds) returned with HTTP 503 when an
/// external policy advisor is unavailable or misses its deadline (`POL-018`).
pub const DEFAULT_ADVISOR_RETRY_AFTER_SECS: u32 = 5;

/// Placement and validated deadline of an external policy advisor (`POL-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisorPlacement {
    /// Co-located on the same host (strictly 5 ms deadline).
    LocalHost,
    /// Remote advisor service (explicit deadline in `1..=50` ms).
    Remote {
        /// Validated deadline (`1..=50` ms).
        deadline: Duration,
    },
}

/// Configuration error when constructing an [`AdvisorPlacement`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdvisorConfigError {
    /// Remote advisor deadline was zero or exceeded [`MAX_REMOTE_ADVISOR_DEADLINE`] (50 ms).
    #[error("remote advisor deadline {requested_ms} ms must be between 1 and 50 ms (POL-033)")]
    InvalidRemoteDeadline {
        /// Requested deadline in milliseconds.
        requested_ms: u64,
    },
}

impl AdvisorPlacement {
    /// Constructs a remote advisor placement after validating `1 <= deadline <= 50 ms`
    /// (`POL-033`).
    ///
    /// # Errors
    /// Returns [`AdvisorConfigError::InvalidRemoteDeadline`] if `deadline` is
    /// zero or exceeds 50 ms.
    pub fn remote(deadline: Duration) -> Result<Self, AdvisorConfigError> {
        if deadline.is_zero() || deadline > MAX_REMOTE_ADVISOR_DEADLINE {
            return Err(AdvisorConfigError::InvalidRemoteDeadline {
                requested_ms: u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX),
            });
        }
        Ok(Self::Remote { deadline })
    }

    /// Effective deadline enforced on every advisor call (`POL-033`).
    #[must_use]
    pub const fn deadline(self) -> Duration {
        match self {
            Self::LocalHost => LOCAL_ADVISOR_DEADLINE,
            Self::Remote { deadline } => deadline,
        }
    }
}

/// Fixed-contract request sent to the external policy advisor (`POL-029`),
/// mirroring every field of the Engine's own [`DecisionInput`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorRequest {
    /// Contract schema version (`ADVISOR_CONTRACT_VERSION == 1`).
    pub contract_version: u32,
    /// Principal identity and Registry metadata.
    pub principal: AdvisorPrincipal,
    /// Policy action (`tools/call` or `tools/list`).
    pub action: String,
    /// Target tool identity and Registry metadata.
    pub tool: AdvisorTool,
    /// Exact call context evaluated by Cedar.
    pub context: AdvisorContext,
}

/// Principal fields in [`AdvisorRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorPrincipal {
    /// SPIFFE ID.
    pub id: SpiffeId,
    /// Registry entry name.
    pub entry: BackendName,
    /// Trust tier (`0..=3`).
    pub trust_tier: TrustTier,
    /// Autonomy level (`L1..=L4`).
    pub autonomy_level: AutonomyLevel,
}

/// Tool fields in [`AdvisorRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorTool {
    /// Owning team namespace.
    pub namespace: Namespace,
    /// Backend Registry entry.
    pub backend: BackendName,
    /// Tool name.
    pub name: ToolName,
    /// Registered action classes.
    pub classes: ActionClasses,
    /// Registered effect.
    pub effect: Effect,
    /// Backend trust tier.
    pub server_trust_tier: TrustTier,
    /// Whether backend is an agent.
    pub agentic: bool,
}

/// Call context fields in [`AdvisorRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorContext {
    /// Delegation subject.
    pub sub: Subject,
    /// Token scopes.
    pub scope: BTreeSet<ScopeName>,
    /// Effective delegation tree taint flags (`TaintView::Unknown` maps to fully tainted).
    pub tree: TaintFlags,
    /// Typed tool arguments.
    pub input: Value,
    /// Per-argument data zones.
    pub arg_zones: Value,
    /// Relationship / task-scope check outcome (`POL-130`).
    pub record_in_task_scope: bool,
    /// Enforcement mode.
    pub mode: EnforcementMode,
    /// High-assurance flag.
    pub high_assurance: bool,
    /// Remaining delegation hops.
    pub hops_left: u8,
    /// Key custody class.
    pub key_custody: KeyCustody,
    /// Verified approved rule IDs for this exact request.
    pub approved_rules: BTreeSet<RuleId>,
}

impl AdvisorRequest {
    /// Builds the fixed-contract [`AdvisorRequest`] directly from the Engine's
    /// [`DecisionInput`] (`POL-029`), guaranteeing field-for-field identity.
    #[must_use]
    pub fn from_decision_input(input: &DecisionInput) -> Self {
        let action = match input.action {
            PolicyAction::ToolsCall => "tools/call".to_owned(),
            PolicyAction::ToolsList => "tools/list".to_owned(),
        };
        let approved_rules: BTreeSet<RuleId> =
            input.context.approved_rules.iter().cloned().collect();

        Self {
            contract_version: ADVISOR_CONTRACT_VERSION,
            principal: AdvisorPrincipal {
                id: input.principal.id.clone(),
                entry: input.principal.entry.clone(),
                trust_tier: input.principal.trust_tier,
                autonomy_level: input.principal.autonomy_level,
            },
            action,
            tool: AdvisorTool {
                namespace: input.resource.namespace.clone(),
                backend: input.resource.backend.clone(),
                name: input.resource.name.clone(),
                classes: input.resource.classes.clone(),
                effect: input.resource.effect,
                server_trust_tier: input.resource.server_trust_tier,
                agentic: input.resource.agentic,
            },
            context: AdvisorContext {
                sub: input.context.sub.clone(),
                scope: input.context.scope.clone(),
                tree: input.context.tree.effective(),
                input: input.context.input.clone(),
                arg_zones: input.context.arg_zones.clone(),
                record_in_task_scope: input.context.record_in_task_scope,
                mode: input.context.mode,
                high_assurance: input.context.high_assurance,
                hops_left: input.context.hops_left,
                key_custody: input.context.key_custody,
                approved_rules,
            },
        }
    }
}

/// Approval hold specification returned by an external policy advisor (`POL-030`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorHold {
    /// Qualified rule identifier requiring human approval.
    pub rule: RuleId,
    /// Optional human-readable approval prompt category (never contains secrets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

/// The three and only three answers an external policy advisor may return
/// (`POL-030`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorVerdict {
    /// Advisor has no objection (`POL-031`). Never creates a Cedar permit.
    Allow,
    /// Advisor objects and denies the request (`POL-009`, `POL-023`).
    Deny {
        /// Optional advisor rule identifier recorded in audit telemetry.
        advisor_rule: Option<String>,
    },
    /// Advisor requires human approval (`POL-030`).
    RequireApproval {
        /// Hold specification requested by the advisor.
        hold: AdvisorHold,
    },
}

impl AdvisorVerdict {
    fn claims_cedar_rule(&self, cedar_holds: Option<&Holds>) -> bool {
        let rule = match self {
            Self::Deny {
                advisor_rule: Some(rule),
            } => rule.as_str(),
            Self::RequireApproval { hold } => hold.rule.as_str(),
            Self::Allow | Self::Deny { advisor_rule: None } => return false,
        };
        rule.starts_with("platform::")
            || cedar_holds
                .is_some_and(|holds| holds.iter().any(|hold| hold.rule().as_str() == rule))
    }
}

/// Response from a [`PolicyAdvisorPort`] including measured call latency so
/// deadline enforcement is testable without ambient wall clocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorReply {
    /// Advisor's verdict (`allow`, `deny`, or `require_approval`).
    pub verdict: AdvisorVerdict,
    /// Measured duration of the advisor call.
    pub elapsed: Duration,
}

/// Transport/protocol failures from the external policy advisor (`POL-018`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdvisorError {
    /// Advisor unreachable or returned a transport/5xx error.
    #[error("external policy advisor unavailable")]
    Unavailable,
    /// Advisor exceeded its deadline (`POL-033`).
    #[error("external policy advisor exceeded deadline of {deadline_ms} ms")]
    Timeout {
        /// Enforced deadline in milliseconds.
        deadline_ms: u64,
    },
    /// Advisor returned a response outside `{allow, deny, require_approval}`.
    #[error("external policy advisor returned malformed response")]
    MalformedReply,
}

/// Port implemented by the Engine's HTTP/mTLS client to an organisation's
/// external OPA / policy advisor service (`POL-009`, `POL-023`, `POL-028`).
pub trait PolicyAdvisorPort {
    /// Queries the external advisor with `request` and strict `deadline`.
    ///
    /// # Errors
    /// Returns [`AdvisorError`] when the advisor is unreachable, slow, or
    /// returns an unparseable verdict.
    fn advise(
        &mut self,
        request: &AdvisorRequest,
        deadline: Duration,
    ) -> Result<AdvisorReply, AdvisorError>;
}

/// Which evaluator caused a denial when composing Cedar and the advisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenySource {
    /// Cedar policy denied (platform floor, missing permit, team forbid or error).
    Cedar,
    /// External policy advisor objected to a Cedar-permitted call.
    Advisor,
}

/// Structured outage response when the external advisor is unavailable or late
/// (`POL-018`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorOutage {
    /// Always HTTP `503`.
    pub http_status: u16,
    /// `Retry-After` header value in seconds (`>= 1`).
    pub retry_after_secs: u32,
    /// Standard refusal reason (`Reason::DependencyUnavailable`).
    pub reason: Reason,
    /// Underlying failure detail.
    pub detail: AdvisorError,
}

/// Final composed decision of Cedar + optional restrict-only external policy
/// advisor (`POL-009`, `POL-015`, `POL-018`, `POL-020`, `POL-023`, `POL-031`).
#[derive(Debug)]
pub enum ComposedDecision {
    /// Every evaluator allowed. Carries Cedar's unforgeable [`Permit`].
    Allow(Permit),
    /// Denied by Cedar or by the external advisor.
    Deny {
        /// Whether Cedar or the advisor caused the denial.
        source: DenySource,
        /// Standard refusal reason (`PolicyDenied` or `PolicyError`).
        reason: Reason,
        /// Cedar denial detail (present when `source == DenySource::Cedar`).
        cedar_denial: Option<Denial>,
        /// Optional advisor rule identifier (present when `source == DenySource::Advisor`).
        advisor_rule: Option<String>,
    },
    /// Held for human approval by Cedar and/or the advisor.
    RequireApproval {
        /// Holds emitted by Cedar (if any).
        cedar_holds: Option<Holds>,
        /// Additional hold emitted by the advisor (if any).
        advisor_hold: Option<AdvisorHold>,
    },
    /// Advisor unavailable or slow past deadline (`POL-018`): HTTP 503
    /// with `Retry-After`, NEVER allow.
    Outage(AdvisorOutage),
}

/// Composes a Cedar [`Decision`] with an optional restrict-only external
/// [`PolicyAdvisorPort`] (`POL-009`, `POL-015`, `POL-018`, `POL-020`, `POL-023`,
/// `POL-029..033`).
///
/// - If `advisor` is `None`: returns Cedar's decision directly and makes zero
///   advisor calls (`POL-009`).
/// - If Cedar returned [`Decision::Deny`]: returns `ComposedDecision::Deny`
///   immediately — an advisor can NEVER turn a Cedar deny into a permit
///   (`POL-020`, `POL-023`, `POL-031`).
/// - If Cedar returned `Allow(permit)` or `RequireApproval(holds)` and an
///   advisor is configured: sends [`AdvisorRequest::from_decision_input`]
///   with `placement.deadline()`.
///   - Transport failure or `reply.elapsed > placement.deadline()` -> `Outage`
///     (HTTP `503` + `Retry-After`, NEVER allow — `POL-018`, `POL-033`).
///   - Malformed replies and claims on platform or Cedar hold rule IDs -> `PolicyError`.
///   - Advisor `Deny` -> `Deny` (`POL-009`, `POL-015`, `POL-023`).
///   - Advisor `RequireApproval` -> `RequireApproval` (`POL-030`).
///   - Advisor `Allow` -> keeps Cedar's exact `Allow(permit)` or
///     `RequireApproval(holds)` (`POL-031`).
pub fn compose_with_advisor(
    input: &DecisionInput,
    cedar_decision: Decision,
    advisor: Option<(&mut dyn PolicyAdvisorPort, AdvisorPlacement)>,
) -> ComposedDecision {
    // 1. Cedar Deny ALWAYS wins immediately (`POL-015`, `POL-020`, `POL-031`).
    let (cedar_permit, cedar_holds) = match cedar_decision {
        Decision::Deny(denial) => {
            let reason = denial.reason();
            return ComposedDecision::Deny {
                source: DenySource::Cedar,
                reason,
                cedar_denial: Some(denial),
                advisor_rule: None,
            };
        }
        Decision::Allow(permit) => (Some(permit), None),
        Decision::RequireApproval(holds) => (None, Some(holds)),
    };

    // 2. No advisor configured -> Cedar decision stands with zero advisor calls (`POL-009`).
    let Some((port, placement)) = advisor else {
        return match (cedar_permit, cedar_holds) {
            (Some(permit), _) => ComposedDecision::Allow(permit),
            (None, Some(holds)) => ComposedDecision::RequireApproval {
                cedar_holds: Some(holds),
                advisor_hold: None,
            },
            (None, None) => ComposedDecision::Deny {
                source: DenySource::Cedar,
                reason: Reason::PolicyError,
                cedar_denial: None,
                advisor_rule: None,
            },
        };
    };

    // 3. Consult advisor with identical DecisionInput over fixed contract (`POL-029`).
    let deadline = placement.deadline();
    let request = AdvisorRequest::from_decision_input(input);
    let reply = port.advise(&request, deadline).and_then(|reply| {
        if reply.elapsed > deadline {
            let deadline_ms = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
            Err(AdvisorError::Timeout { deadline_ms })
        } else if reply.verdict.claims_cedar_rule(cedar_holds.as_ref()) {
            Err(AdvisorError::MalformedReply)
        } else {
            Ok(reply)
        }
    });
    let reply = match reply {
        Ok(reply) => reply,
        Err(AdvisorError::MalformedReply) => {
            return ComposedDecision::Deny {
                source: DenySource::Advisor,
                reason: Reason::PolicyError,
                cedar_denial: None,
                advisor_rule: None,
            };
        }
        Err(detail @ (AdvisorError::Unavailable | AdvisorError::Timeout { .. })) => {
            return ComposedDecision::Outage(AdvisorOutage {
                http_status: 503,
                retry_after_secs: DEFAULT_ADVISOR_RETRY_AFTER_SECS,
                reason: Reason::DependencyUnavailable,
                detail,
            });
        }
    };

    // 4. Restrict-only composition (`POL-015`, `POL-020`, `POL-023`, `POL-030`, `POL-031`).
    match reply.verdict {
        AdvisorVerdict::Allow => match (cedar_permit, cedar_holds) {
            (Some(permit), _) => ComposedDecision::Allow(permit),
            (None, Some(holds)) => ComposedDecision::RequireApproval {
                cedar_holds: Some(holds),
                advisor_hold: None,
            },
            (None, None) => ComposedDecision::Deny {
                source: DenySource::Cedar,
                reason: Reason::PolicyError,
                cedar_denial: None,
                advisor_rule: None,
            },
        },
        AdvisorVerdict::Deny { advisor_rule } => ComposedDecision::Deny {
            source: DenySource::Advisor,
            reason: Reason::PolicyDenied,
            cedar_denial: None,
            advisor_rule,
        },
        AdvisorVerdict::RequireApproval { hold } => ComposedDecision::RequireApproval {
            cedar_holds,
            advisor_hold: Some(hold),
        },
    }
}
