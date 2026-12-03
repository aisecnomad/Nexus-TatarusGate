//! The outcome of gate 5 (spec: *Authorization and policy*).
//!
//! Callers outside TatarusGate only ever see [`DenyReason::caller_code`], a
//! short fixed list; rule ids and error detail go to the receipt, never to
//! the caller, and policy text never leaves the Engine (denial probing).

use std::fmt;

/// A namespaced policy rule identifier, for example `floor::no-prod-drop` or
/// `payments::large-transfer`. Taken from a policy's `@id` annotation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(String);

/// A rule id that does not have the required shape.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid rule id")]
pub struct InvalidRuleId;

impl RuleId {
    /// Longest accepted id.
    pub const MAX_LEN: usize = 128;

    /// Parses `namespace::name`. Only `[A-Za-z0-9_.:-]` is accepted, so a rule
    /// id can be embedded in a Cedar string literal and a receipt without
    /// escaping, and the namespace is the text before the first `::`.
    ///
    /// # Errors
    /// [`InvalidRuleId`] for any other shape.
    pub fn new(text: impl Into<String>) -> Result<Self, InvalidRuleId> {
        let text = text.into();
        let charset_ok = text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
        let shape_ok = match text.split_once("::") {
            Some((ns, rest)) => {
                !ns.is_empty()
                    && !rest.is_empty()
                    && !ns.contains(':')
                    && !rest.starts_with(':')
                    && !rest.ends_with(':')
            }
            None => false,
        };
        if text.len() > Self::MAX_LEN || !charset_ok || !shape_ok {
            return Err(InvalidRuleId);
        }
        Ok(Self(text))
    }

    /// The id text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The namespace: the text before the first `::`.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.0.split_once("::").map_or("", |(ns, _)| ns)
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who must sign an approval for one holding rule (spec: *Human approval*,
/// "Who may approve").
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApproverSpec {
    /// The user in `sub`, for their own data.
    Subject,
    /// A policy-named approver group. Group approvers may not be the `sub`
    /// user or the owner of any agent in the actor chain; the Token Service
    /// enforces that at mint.
    Group(String),
}

impl ApproverSpec {
    /// Parses `subject` or `group:<name>` (the `@approvers` annotation and the
    /// advisor answer use the same form).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text == "subject" {
            return Some(Self::Subject);
        }
        let group = text.strip_prefix("group:")?;
        let ok = !group.is_empty()
            && group.len() <= 128
            && group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        ok.then(|| Self::Group(group.to_owned()))
    }
}

impl fmt::Display for ApproverSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Subject => f.write_str("subject"),
            Self::Group(g) => write!(f, "group:{g}"),
        }
    }
}

/// Which evaluator produced a hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HoldSource {
    /// The platform floor.
    Floor,
    /// The team policy.
    Team,
    /// The external policy advisor (OPA).
    Advisor,
}

/// One rule holding the call for approval. Each rule's approvers must sign;
/// an approval for one rule never lifts another (spec: composition).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hold {
    /// The holding rule.
    pub rule_id: RuleId,
    /// Who must approve.
    pub approvers: ApproverSpec,
    /// Distinct approvers required (1–3); 2 for "two approvers above higher limit".
    pub min_approvers: u8,
    /// Where the hold came from.
    pub source: HoldSource,
}

/// Why a call was denied. Detailed for receipts; see [`Self::caller_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// A `forbid` without an approval effect matched (floor or team).
    PolicyDenied,
    /// No team `permit` matched (default deny).
    NoPermit,
    /// The external advisor objected.
    AdvisorDenied,
    /// Evaluation could not complete; spec: "any gate-5 error = deny with
    /// reason `policy_error`".
    PolicyError,
}

impl DenyReason {
    /// The reason code callers see (spec: callers get a reason from a short
    /// fixed list + stage + trace id, never policy text).
    #[must_use]
    pub fn caller_code(self) -> &'static str {
        match self {
            Self::PolicyDenied | Self::NoPermit | Self::AdvisorDenied => "policy_denied",
            Self::PolicyError => "policy_error",
        }
    }
}

/// What failed when the reason is [`DenyReason::PolicyError`]. Recorded in
/// the receipt; carries no attacker-chosen text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyErrorKind {
    /// Cedar reported an evaluation error for at least one policy.
    Evaluation,
    /// The request context or entities could not be converted to Cedar values.
    Conversion,
    /// The Cedar request could not be built.
    Request,
    /// The caller-supplied context carried a reserved key (`approved_rules`).
    ReservedContextKey,
    /// The advisor answer was not a valid answer.
    AdvisorAnswer,
}

/// A dependency whose absence is an outage (HTTP 503), never a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dependency {
    /// The external policy advisor missed its deadline or was unreachable.
    Advisor,
}

/// The gate 5 outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Every evaluator allowed; `deciding_rule` is the team permit for the receipt.
    Allow {
        /// The team `permit` that matched (lowest id when several matched).
        deciding_rule: RuleId,
    },
    /// Final refusal (HTTP 403 or JSON-RPC -32080).
    Deny {
        /// Why.
        reason: DenyReason,
        /// The deciding rule, when one rule decided.
        rule: Option<RuleId>,
        /// Detail when `reason` is [`DenyReason::PolicyError`].
        error: Option<PolicyErrorKind>,
    },
    /// Allowed only once every hold is approved. Already re-checked: with all
    /// holds approved the request would be allowed ("nobody asked in vain").
    RequireApproval {
        /// Sorted, de-duplicated holds.
        holds: Vec<Hold>,
    },
    /// A dependency was unavailable: HTTP 503 with `Retry-After`, never a deny.
    Unavailable {
        /// Which dependency.
        dependency: Dependency,
    },
}

impl Decision {
    pub(crate) fn deny(reason: DenyReason, rule: Option<RuleId>) -> Self {
        Self::Deny {
            reason,
            rule,
            error: None,
        }
    }

    pub(crate) fn error(kind: PolicyErrorKind) -> Self {
        Self::Deny {
            reason: DenyReason::PolicyError,
            rule: None,
            error: Some(kind),
        }
    }

    /// Whether the call may proceed now.
    #[must_use]
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_namespaced_and_plain() {
        assert!(RuleId::new("floor::no-drop").is_ok());
        assert!(RuleId::new("payments::large.transfer_2").is_ok());
        for bad in [
            "nodouble", "::x", "x::", "a:::b", "a::b\"", "a::b c", "x::y::",
        ] {
            assert!(RuleId::new(bad).is_err(), "{bad}");
        }
        assert_eq!(
            RuleId::new("team::x::y").map(|r| r.namespace().to_owned()),
            Ok("team".to_owned())
        );
    }

    #[test]
    fn approver_specs_parse_strictly() {
        assert_eq!(ApproverSpec::parse("subject"), Some(ApproverSpec::Subject));
        assert_eq!(
            ApproverSpec::parse("group:treasury"),
            Some(ApproverSpec::Group("treasury".into()))
        );
        assert_eq!(ApproverSpec::parse("group:"), None);
        assert_eq!(ApproverSpec::parse("group:a b"), None);
        assert_eq!(ApproverSpec::parse("anyone"), None);
    }

    #[test]
    fn callers_see_only_fixed_codes() {
        assert_eq!(DenyReason::NoPermit.caller_code(), "policy_denied");
        assert_eq!(DenyReason::AdvisorDenied.caller_code(), "policy_denied");
        assert_eq!(DenyReason::PolicyError.caller_code(), "policy_error");
    }
}
