//! Publish-time lint and shadow evaluation (`POL-136`, `POL-137`, `POL-138`).
//!
//! - [`lint_for_publish`] runs `tatarus-policy::lint` (catching unmatchable
//!   rules per `POL-136`) and additionally identifies permits that are always
//!   overridden by an unconditional/covering forbid (`POL-137`).
//! - [`run_shadow_evaluation`] replays recorded [`ShadowCase`] inputs through
//!   both the active and candidate [`PolicyStore`]s and lists EVERY request
//!   whose decision would change (`POL-138`), without recording raw argument
//!   values, tokens or PII.

use std::collections::BTreeSet;

use tatarus_core::{BackendName, Namespace, Reason, RuleId, SpiffeId, ToolName};
use tatarus_policy::{
    BundleOwner, BundleSource, Decision, DecisionInput, Finding, FindingKind, PolicyAction,
    PolicyStore, Severity, evaluate, lint,
};

/// A recorded request replayed during shadow evaluation (`POL-138`).
#[derive(Debug, Clone)]
pub struct ShadowCase {
    /// Stable opaque identifier of the recorded request (never a token or secret).
    pub case_id: String,
    /// Exact typed [`DecisionInput`] evaluated by the Engine.
    pub input: DecisionInput,
}

/// Sanitized decision summary emitted by shadow evaluation (`POL-138`).
///
/// Intentionally contains no tokens, request arguments or user PII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowDecision {
    /// Request was permitted by policy.
    Allow {
        /// Matching permit rule IDs.
        rules: Vec<RuleId>,
    },
    /// Request was denied by policy.
    Deny {
        /// Standard refusal reason (`PolicyDenied` or `PolicyError`).
        reason: Reason,
        /// Forbid rule IDs (when denied by explicit forbid).
        rules: Vec<RuleId>,
    },
    /// Request was held for human approval.
    RequireApproval {
        /// Rule IDs requiring approval (sorted for deterministic comparison).
        rules: Vec<RuleId>,
    },
}

impl ShadowDecision {
    /// Summarizes a `tatarus-policy` [`Decision`] without copying raw inputs.
    #[must_use]
    pub fn from_decision(decision: &Decision) -> Self {
        match decision {
            Decision::Allow(permit) => {
                let mut rules = permit.rules().to_vec();
                rules.sort();
                Self::Allow { rules }
            }
            Decision::Deny(denial) => {
                let rules: Vec<RuleId> = denial.deciding_rule().cloned().into_iter().collect();
                Self::Deny {
                    reason: denial.reason(),
                    rules,
                }
            }
            Decision::RequireApproval(holds) => {
                let mut rules: Vec<RuleId> = holds.iter().map(|h| h.rule().clone()).collect();
                rules.sort();
                Self::RequireApproval { rules }
            }
        }
    }

    /// Coarse outcome class (Allow / Deny / RequireApproval) ignoring rule-ID
    /// renames.
    #[must_use]
    pub const fn outcome_class(&self) -> DecisionOutcomeClass {
        match self {
            Self::Allow { .. } => DecisionOutcomeClass::Allow,
            Self::Deny { .. } => DecisionOutcomeClass::Deny,
            Self::RequireApproval { .. } => DecisionOutcomeClass::RequireApproval,
        }
    }
}

/// Coarse outcome class of a policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionOutcomeClass {
    /// Allowed.
    Allow,
    /// Denied.
    Deny,
    /// Held for human approval.
    RequireApproval,
}

/// One recorded request whose decision changed between the active and candidate
/// bundles (`POL-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowChange {
    /// Opaque recorded case ID.
    pub case_id: String,
    /// Principal SPIFFE ID.
    pub principal: SpiffeId,
    /// Policy action (`tools/call` or `tools/list`).
    pub action: PolicyAction,
    /// Target backend.
    pub backend: BackendName,
    /// Target tool.
    pub tool: ToolName,
    /// Decision under the active bundle.
    pub active_decision: ShadowDecision,
    /// Decision under the candidate bundle.
    pub candidate_decision: ShadowDecision,
}

/// Summary report produced by [`run_shadow_evaluation`] (`POL-138`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowReport {
    /// Total recorded requests replayed.
    pub total_replayed: usize,
    /// Number of requests whose decision outcome class was unchanged.
    pub unchanged: usize,
    /// Every recorded request whose decision outcome class changed.
    pub changes: Vec<ShadowChange>,
    /// Count of requests that changed from Deny/RequireApproval to Allow.
    pub newly_allowed: usize,
    /// Count of requests that changed from Allow/RequireApproval to Deny.
    pub newly_denied: usize,
    /// Count of requests that changed from Allow/Deny to RequireApproval.
    pub newly_held: usize,
}

impl ShadowReport {
    /// Whether zero recorded requests changed their decision outcome.
    #[must_use]
    pub fn is_neutral(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Replays `cases` against both `active` and `candidate` [`PolicyStore`]s and
/// lists EVERY recorded request whose decision outcome changes (`POL-138`).
#[must_use]
pub fn run_shadow_evaluation(
    active: &PolicyStore,
    candidate: &PolicyStore,
    cases: &[ShadowCase],
) -> ShadowReport {
    let mut changes = Vec::new();
    let mut unchanged = 0usize;
    let mut newly_allowed = 0usize;
    let mut newly_denied = 0usize;
    let mut newly_held = 0usize;

    for case in cases {
        let old_dec = ShadowDecision::from_decision(&evaluate(active, &case.input));
        let new_dec = ShadowDecision::from_decision(&evaluate(candidate, &case.input));

        if old_dec.outcome_class() == new_dec.outcome_class() {
            unchanged = unchanged.saturating_add(1);
            continue;
        }

        match new_dec.outcome_class() {
            DecisionOutcomeClass::Allow => {
                newly_allowed = newly_allowed.saturating_add(1);
            }
            DecisionOutcomeClass::Deny => {
                newly_denied = newly_denied.saturating_add(1);
            }
            DecisionOutcomeClass::RequireApproval => {
                newly_held = newly_held.saturating_add(1);
            }
        }

        changes.push(ShadowChange {
            case_id: case.case_id.clone(),
            principal: case.input.principal.id.clone(),
            action: case.input.action,
            backend: case.input.resource.backend.clone(),
            tool: case.input.resource.name.clone(),
            active_decision: old_dec,
            candidate_decision: new_dec,
        });
    }

    ShadowReport {
        total_replayed: cases.len(),
        unchanged,
        changes,
        newly_allowed,
        newly_denied,
        newly_held,
    }
}

/// Finding emitted when a permit is always overridden by a forbid (`POL-137`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverriddenPermit {
    /// Permit rule ID that is shadowed.
    pub permit_rule: RuleId,
    /// Forbid rule ID that always overrides the permit.
    pub overridden_by: RuleId,
}

/// Combined publish-time lint report (`POL-136`, `POL-137`).
#[derive(Debug, Clone)]
pub struct PublishLintReport {
    /// Findings directly from `tatarus-policy::lint` (including Cedar validator
    /// warnings for impossible/unmatchable rules per `POL-136`).
    pub policy_findings: Vec<Finding>,
    /// Permits reported as always overridden by an unconditional or identically
    /// scoped forbid (`POL-137`).
    pub overridden_permits: Vec<OverriddenPermit>,
}

impl PublishLintReport {
    /// Whether any error-severity finding blocks bundle loading/publication.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.policy_findings
            .iter()
            .any(|f| f.severity() == Severity::Error)
    }

    /// Returns rule references flagged by Cedar's validator as impossible /
    /// unmatchable (`POL-136`).
    #[must_use]
    pub fn unmatchable_rules(&self) -> Vec<String> {
        self.policy_findings
            .iter()
            .filter(|f| {
                matches!(
                    &f.kind,
                    FindingKind::ValidationWarning(msg)
                        if msg.to_ascii_lowercase().contains("impossible")
                            || msg.to_ascii_lowercase().contains("never evaluates to true")
                )
            })
            .filter_map(|f| f.policy.as_ref().map(ToString::to_string))
            .collect()
    }
}

/// Runs publish-time linting (`POL-136`, `POL-137`) on a candidate bundle
/// against `tatarus-policy::lint` and checks for permits unconditionally
/// shadowed by forbids in either `floor_policies` or the candidate bundle.
///
/// The permit-override check (`POL-137`) inspects parsed policy heads and
/// conditions so it catches:
/// 1. Any unconditional forbid (`forbid(...)` with no `when`/`unless` clause)
///    whose principal/action/resource scope subsumes a permit's scope.
/// 2. Any forbid (not an approval rule) with the same scope and identical
///    normalized `when` condition as a permit.
#[must_use]
pub fn lint_for_publish(
    owner: &BundleOwner,
    source: BundleSource<'_>,
    floor_policies: Option<&str>,
) -> PublishLintReport {
    let policy_findings = lint(owner, &source);
    let overridden_permits = detect_overridden_permits(owner, source.policies, floor_policies);

    PublishLintReport {
        policy_findings,
        overridden_permits,
    }
}

/// Lightweight structural representation of a top-level Cedar policy used for
/// `POL-137` shadowed-permit reporting.
#[derive(Debug, Clone)]
struct SimplePolicy {
    is_permit: bool,
    is_approval: bool,
    rule_id: RuleId,
    head_normalized: String,
    when_normalized: Option<String>,
    has_unless: bool,
}

fn detect_overridden_permits(
    owner: &BundleOwner,
    bundle_text: &str,
    floor_policies: Option<&str>,
) -> Vec<OverriddenPermit> {
    let team_policies = extract_simple_policies(owner, bundle_text);
    let mut forbids: Vec<SimplePolicy> = team_policies
        .iter()
        .filter(|p| !p.is_permit && !p.is_approval)
        .cloned()
        .collect();

    if let Some(floor_text) = floor_policies {
        let floor_parsed = extract_simple_policies(&BundleOwner::Platform, floor_text);
        forbids.extend(
            floor_parsed
                .into_iter()
                .filter(|p| !p.is_permit && !p.is_approval),
        );
    }

    let mut seen: BTreeSet<(RuleId, RuleId)> = BTreeSet::new();
    let mut overridden = Vec::new();

    for permit in team_policies.iter().filter(|p| p.is_permit) {
        for forbid in &forbids {
            if forbid_always_overrides_permit(forbid, permit)
                && seen.insert((permit.rule_id.clone(), forbid.rule_id.clone()))
            {
                overridden.push(OverriddenPermit {
                    permit_rule: permit.rule_id.clone(),
                    overridden_by: forbid.rule_id.clone(),
                });
            }
        }
    }

    overridden
}

fn forbid_always_overrides_permit(forbid: &SimplePolicy, permit: &SimplePolicy) -> bool {
    // An `unless` clause on a forbid creates exceptions, so it may not always
    // override every match of the permit.
    if forbid.has_unless {
        return false;
    }

    let scope_covers = is_wildcard_head(&forbid.head_normalized)
        || forbid.head_normalized == permit.head_normalized;
    if !scope_covers {
        return false;
    }

    match &forbid.when_normalized {
        // Unconditional forbid (`when` absent or `when { true }`).
        None => true,
        Some(f_when) if f_when == "true" => true,
        // Identical `when` condition on both forbid and permit.
        Some(f_when) => permit
            .when_normalized
            .as_ref()
            .is_some_and(|p_when| p_when == f_when),
    }
}

fn is_wildcard_head(head: &str) -> bool {
    // Broad `principal, action, resource` or `principal is Tatarus::Agent, action, resource is Tatarus::Tool`
    // without specific `==` entity pins.
    !head.contains("==") && !head.contains("in[")
}

fn extract_simple_policies(owner: &BundleOwner, text: &str) -> Vec<SimplePolicy> {
    let mut out = Vec::new();
    let mut rest = strip_line_comments(text);

    while !rest.is_empty() {
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        let Some(semi_idx) = find_policy_end(trimmed) else {
            break;
        };
        let Some(stmt) = trimmed.get(..semi_idx) else {
            break;
        };
        if let Some(p) = parse_simple_policy(owner, stmt) {
            out.push(p);
        }
        rest = trimmed
            .get(semi_idx.saturating_add(1)..)
            .unwrap_or_default()
            .to_owned();
    }

    out
}

fn strip_line_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for line in input.lines() {
        let mut in_str = false;
        let mut escaped = false;
        let bytes = line.as_bytes();
        let mut cut = line.len();
        let mut i = 0usize;
        while i < bytes.len() {
            let Some(&b) = bytes.get(i) else {
                break;
            };
            if escaped {
                escaped = false;
                i = i.saturating_add(1);
                continue;
            }
            if in_str {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
                cut = i;
                break;
            }
            i = i.saturating_add(1);
        }
        if let Some(prefix) = line.get(..cut) {
            out.push_str(prefix);
        }
        out.push('\n');
    }
    out
}

fn find_policy_end(s: &str) -> Option<usize> {
    let mut in_str = false;
    let mut escaped = false;
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => brace_depth = brace_depth.saturating_add(1),
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ';' if brace_depth == 0 && paren_depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

fn parse_simple_policy(owner: &BundleOwner, stmt: &str) -> Option<SimplePolicy> {
    let raw_id = extract_annotation(stmt, "@id(")?;
    let rule_id = qualify_rule_id(owner, &raw_id)?;
    let is_approval = extract_annotation(stmt, "@effect(").is_some_and(|e| e == "require_approval");

    let permit_pos = find_keyword_outside_strings(stmt, "permit");
    let forbid_pos = find_keyword_outside_strings(stmt, "forbid");
    let (is_permit, kw_end) = match (permit_pos, forbid_pos) {
        (Some(p), Some(f)) => {
            if p < f {
                (true, p.saturating_add(6))
            } else {
                (false, f.saturating_add(6))
            }
        }
        (Some(p), None) => (true, p.saturating_add(6)),
        (None, Some(f)) => (false, f.saturating_add(6)),
        (None, None) => return None,
    };

    let after_kw = stmt.get(kw_end..)?.trim_start();
    let (head_raw, after_head) = extract_balanced_group(after_kw, '(', ')')?;
    let head_normalized = normalize_ws(head_raw);

    let has_unless = find_keyword_outside_strings(after_head, "unless").is_some();
    let when_normalized = find_keyword_outside_strings(after_head, "when").and_then(|pos| {
        let tail = after_head.get(pos.saturating_add(4)..)?.trim_start();
        let (body, _) = extract_balanced_group(tail, '{', '}')?;
        Some(normalize_ws(body))
    });

    Some(SimplePolicy {
        is_permit,
        is_approval,
        rule_id,
        head_normalized,
        when_normalized,
        has_unless,
    })
}

fn qualify_rule_id(owner: &BundleOwner, raw: &str) -> Option<RuleId> {
    if raw.contains("::") {
        RuleId::parse(raw).ok()
    } else {
        let qualified = match owner {
            BundleOwner::Platform => format!("platform::{raw}"),
            BundleOwner::Team(ns) => format!("{}::{raw}", ns.as_str()),
        };
        RuleId::parse(&qualified).ok()
    }
}

fn extract_annotation(stmt: &str, prefix: &str) -> Option<String> {
    let start = stmt.find(prefix)?;
    let tail = stmt.get(start.saturating_add(prefix.len())..)?.trim_start();
    let rest = tail.strip_prefix('"')?;
    let end = rest.find('"')?;
    rest.get(..end).map(ToOwned::to_owned)
}

fn find_keyword_outside_strings(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if escaped {
            escaped = false;
            i = i.saturating_add(1);
            continue;
        }
        if in_str {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' {
            in_str = true;
            i = i.saturating_add(1);
            continue;
        }
        if s.get(i..i.saturating_add(kw_bytes.len())) == Some(kw) {
            let prev_ok = i == 0
                || bytes
                    .get(i.saturating_sub(1))
                    .is_some_and(|p| !p.is_ascii_alphanumeric() && *p != b'_');
            let next_ok = bytes
                .get(i.saturating_add(kw_bytes.len()))
                .is_none_or(|n| !n.is_ascii_alphanumeric() && *n != b'_');
            if prev_ok && next_ok {
                return Some(i);
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn extract_balanced_group(s: &str, open: char, close: char) -> Option<(&str, &str)> {
    let mut chars = s.char_indices();
    let (_, first) = chars.next()?;
    if first != open {
        return None;
    }
    let mut depth = 1usize;
    let mut in_str = false;
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open {
            depth = depth.saturating_add(1);
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                let inner = s.get(open.len_utf8()..idx)?;
                let rest = s.get(idx.saturating_add(close.len_utf8())..)?;
                return Some((inner, rest));
            }
        }
    }
    None
}

fn normalize_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_str = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            out.push(ch);
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
        } else if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
}

/// Convenience helper for constructing a team [`BundleOwner`] in tests and tooling.
#[must_use]
pub fn team_owner(namespace: Namespace) -> BundleOwner {
    BundleOwner::Team(namespace)
}
