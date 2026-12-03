//! The external policy advisor contract (spec: *Authorization and policy*,
//! "Advisor contract": customer OPA, restrict-only).
//!
//! The advisor sees the same input as Cedar and answers `allow`, `deny` or
//! `require_approval`. `allow` means "no objection" and can never grant: it
//! is consulted only when Cedar would allow. Deadlines (5 ms same host,
//! ≤ 50 ms remote) belong to the Engine; a miss is
//! [`AdvisorOutcome::Unavailable`], which gate 5 maps to HTTP 503 — an
//! outage, never a refusal and never an allow.

use tatarus_canon::{Limits, Value, parse};

use crate::compose::{PolicyInput, VerifiedApprovals};
use crate::decision::{ApproverSpec, Hold, HoldSource, RuleId};

/// Namespace prefixed to every advisor rule name, so an advisor can never
/// name (and so ride on an approval of) a floor or team rule.
pub const ADVISOR_NAMESPACE: &str = "advisor";

/// What the advisor said, after strict parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorOutcome {
    /// No objection.
    NoObjection,
    /// Objection: the call is denied.
    Deny {
        /// The advisor's rule, qualified with `advisor::`, if it named one.
        rule: Option<RuleId>,
    },
    /// The call must also be approved under this hold.
    RequireApproval(Hold),
    /// Not a valid answer (unparseable, unknown value, `require_approval`
    /// naming no rule or approvers): denied with `policy_error`.
    Invalid,
    /// Deadline missed or advisor unreachable: HTTP 503.
    Unavailable,
}

/// The advisor as the Engine wires it in (with its deadline applied).
pub trait Advisor {
    /// Asks for an opinion on `input`, given the approvals already verified
    /// for this exact request.
    fn advise(&mut self, input: &PolicyInput, approvals: &VerifiedApprovals) -> AdvisorOutcome;
}

/// Routes without an advisor.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoAdvisor;

impl Advisor for NoAdvisor {
    fn advise(&mut self, _input: &PolicyInput, _approvals: &VerifiedApprovals) -> AdvisorOutcome {
        AdvisorOutcome::NoObjection
    }
}

/// Parses an advisor answer body strictly.
///
/// Accepted forms (no other members):
/// `{"decision":"allow"}`, `{"decision":"deny"}`, `{"decision":"deny","rule":"r"}`,
/// `{"decision":"require_approval","rule":"r","approvers":"group:g"}` with an
/// optional `"min_approvers": 1..=3`. Anything else is [`AdvisorOutcome::Invalid`].
#[must_use]
pub fn parse_advisor_answer(body: &[u8]) -> AdvisorOutcome {
    parse_inner(body).unwrap_or(AdvisorOutcome::Invalid)
}

fn parse_inner(body: &[u8]) -> Option<AdvisorOutcome> {
    let value = parse(body, &Limits::CONTROL).ok()?;
    let object = value.as_object()?;
    if object
        .keys()
        .any(|k| !matches!(k, "decision" | "rule" | "approvers" | "min_approvers"))
    {
        return None;
    }
    let rule = match object.get("rule") {
        None => None,
        Some(v) => Some(qualify(v.as_str()?)?),
    };
    match object.get("decision").and_then(Value::as_str)? {
        "allow" => (object.len() == 1).then_some(AdvisorOutcome::NoObjection),
        "deny" => {
            if object.contains_key("approvers") || object.contains_key("min_approvers") {
                return None;
            }
            Some(AdvisorOutcome::Deny { rule })
        }
        "require_approval" => {
            let rule_id = rule?;
            let approvers = ApproverSpec::parse(object.get("approvers")?.as_str()?)?;
            let min_approvers = match object.get("min_approvers") {
                None => 1,
                Some(v) => {
                    let n = u8::try_from(v.as_number()?.as_i64()?).ok()?;
                    if !(1..=3).contains(&n) {
                        return None;
                    }
                    n
                }
            };
            Some(AdvisorOutcome::RequireApproval(Hold {
                rule_id,
                approvers,
                min_approvers,
                source: HoldSource::Advisor,
            }))
        }
        _ => None,
    }
}

fn qualify(name: &str) -> Option<RuleId> {
    if name.is_empty() || name.contains(':') {
        return None;
    }
    RuleId::new(format!("{ADVISOR_NAMESPACE}::{name}")).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    use super::*;

    #[test]
    fn accepts_the_three_answers() {
        assert_eq!(
            parse_advisor_answer(br#"{"decision":"allow"}"#),
            AdvisorOutcome::NoObjection
        );
        assert_eq!(
            parse_advisor_answer(br#"{"decision":"deny"}"#),
            AdvisorOutcome::Deny { rule: None }
        );
        let AdvisorOutcome::RequireApproval(hold) =
            parse_advisor_answer(br#"{"decision":"require_approval","rule":"big","approvers":"group:risk","min_approvers":2}"#)
        else {
            panic!("expected hold");
        };
        assert_eq!(hold.rule_id.as_str(), "advisor::big");
        assert_eq!(hold.min_approvers, 2);
    }

    #[test]
    fn garbage_is_invalid_never_allow() {
        for body in [
            &b"not json"[..],
            br#"{"decision":"ALLOW"}"#,
            br#"{"decision":"permit"}"#,
            br#"{"decision":"allow","extra":1}"#,
            br#"{"decision":"allow","rule":"x"}"#,
            br#"{"decision":"require_approval"}"#,
            br#"{"decision":"require_approval","rule":"x"}"#,
            br#"{"decision":"require_approval","rule":"floor::x","approvers":"subject"}"#,
            br#"{"decision":"require_approval","rule":"x","approvers":"subject","min_approvers":9}"#,
            br#"{"decision":"deny","decision":"allow"}"#,
            br#"["allow"]"#,
        ] {
            assert_eq!(parse_advisor_answer(body), AdvisorOutcome::Invalid, "{}", String::from_utf8_lossy(body));
        }
    }
}
