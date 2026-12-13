//! The fixed contract between the Engine and the advisor (`POL-029`,
//! `POL-030`).
//!
//! # Request
//!
//! `POST <decision path>?strict-builtin-errors=true` with `Content-Type:
//! application/json` and the body
//!
//! ```json
//! {"input":{"format":"tatarus-policy/decision-input/2","dispatch":{…},"principal":{…},"action":"…","resource":{…},"context":{…}}}
//! ```
//!
//! The value of `input` is the canonical decision-input document, byte for
//! byte.
//!
//! The query parameter is not a choice of the configuration. Without it OPA
//! treats a built-in function that fails (a date that does not parse, a
//! division by zero) as an undefined value, the rule body it is in does not
//! match, and a policy that ends in `allow` then answers `allow`: a deny
//! rule that could not be evaluated would be read as no objection. With it
//! OPA answers `500`, which denies the call.
//!
//! # Answer
//!
//! OPA answers `200` with `{"result":<answer>}`, and `<answer>` is one of:
//!
//! ```json
//! {"decision":"allow"}
//! {"decision":"deny"}
//! {"decision":"deny","rule":"opa::no-refunds-at-night"}
//! {"decision":"require_approval","rule":"opa::large-recipient","approvers":"self","approver_count":1}
//! {"decision":"require_approval","rule":"opa::large-recipient","approvers":"group","group":"finance-approvers","rota":"finance-oncall","approver_count":2}
//! ```
//!
//! Everything else is an answer that cannot be used, and denies:
//!
//! - a body that is not JSON, repeats a member, has a member this version
//!   does not know, or has a member that is `null` (OPA's own `decision_id`
//!   beside `result` is accepted and ignored);
//! - no `result`: the path names a rule the policy does not define;
//! - a `decision` other than those three, in any other spelling;
//! - `require_approval` without a rule, without approvers or without a count
//!   of 1 or 2, because approval is given per rule, and one that asks two
//!   people of `"self"`, which nobody could satisfy. A count is read by its
//!   value, so `1.0` is 1;
//! - a member that does not belong to the decision, such as a rule on
//!   `allow`: an answer that says two things is not read as one of them;
//! - a rule whose owner is not the one configured for this advisor. Rule ids
//!   have the form `<owner>::<name>`, and an approval is matched to a hold by
//!   its rule id, so an advisor that could name any rule could name one of
//!   the platform floor's and be satisfied by an approval given for that.

use std::time::Duration;

use serde::Deserialize;
use tatarus_canon::{Limits, Value, from_value, parse};
use tatarus_core::{GroupName, Namespace, RuleId};
use tatarus_engine::{AdvisorFailure, AdvisorVerdict};
use tatarus_policy::{ApproverCount, Approvers};

/// The deadline for an advisor on the same host.
pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(5);
/// The longest deadline a configuration may set.
pub const MAX_DEADLINE: Duration = Duration::from_millis(50);
/// The largest answer body. The largest answer of the contract, a hold with
/// a group and a rota, is under 700 bytes.
pub const MAX_ANSWER_BYTES: usize = 4096;
/// The name of the rule a deny carries when the advisor gave none.
pub const UNNAMED_DENY: &str = "unnamed-deny";
/// The largest decision-input document an adapter sends unless it is
/// configured otherwise.
pub const DEFAULT_MAX_INPUT_BYTES: usize = 128 * 1024;
/// The largest value that limit may be given.
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// What the adapter adds to the decision path. See the [module](self).
const STRICT: &str = "?strict-builtin-errors=true";

const ANSWER_LIMITS: Limits = Limits::new(MAX_ANSWER_BYTES, 4, 32);
const MAX_PATH_BYTES: usize = 256;
const DATA_API: &str = "/v1/data/";

/// The path of the rule that holds the advisor's decision, for example
/// `/v1/data/tatarus/advisor/decision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionPath(String);

/// The decision path is not a path of OPA's Data API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the decision path must be /v1/data/ followed by one to sixteen segments of letters, digits and underscores"
)]
pub struct InvalidDecisionPath;

impl DecisionPath {
    /// Checks `path`.
    ///
    /// # Errors
    /// Returns [`InvalidDecisionPath`] unless `path` is `/v1/data/` followed
    /// by one to sixteen segments, each of ASCII letters, digits and
    /// underscores and not starting with a digit. That is every Rego package
    /// and rule name that needs no quoting, and it leaves no way to write a
    /// query string, a `..` or an encoded character.
    pub fn parse(path: &str) -> Result<Self, InvalidDecisionPath> {
        let segments = path.strip_prefix(DATA_API).ok_or(InvalidDecisionPath)?;
        let valid_segment = |segment: &str| {
            let mut bytes = segment.bytes();
            bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if path.len() > MAX_PATH_BYTES
            || segments.split('/').count() > 16
            || !segments.split('/').all(valid_segment)
        {
            return Err(InvalidDecisionPath);
        }
        Ok(Self(path.to_owned()))
    }

    /// The path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The request target: the path, and the query that makes OPA report a
    /// built-in function that failed as an error.
    #[must_use]
    pub fn request_target(&self) -> String {
        format!("{}{STRICT}", self.0)
    }
}

/// The request body for a decision-input document: `{"input":<document>}`.
///
/// The document is written into the body as it is. It is canonical JSON
/// already, and writing it through a second encoder would give the advisor
/// bytes that the permit's digest does not cover.
#[must_use]
pub fn request_body(document: &[u8]) -> Vec<u8> {
    const OPEN: &[u8] = b"{\"input\":";
    let mut body = Vec::with_capacity(OPEN.len().saturating_add(document.len()).saturating_add(1));
    body.extend_from_slice(OPEN);
    body.extend_from_slice(document);
    body.push(b'}');
    body
}

/// Reads a member that is there. A member that is `null` is not one that is
/// absent: OPA writes a `null` the policy produced as it is, and a policy
/// that produced one did not say what it meant.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    /// Present when OPA logs decisions. It is not read.
    #[serde(default, deserialize_with = "present")]
    #[expect(
        dead_code,
        reason = "accepted so that an OPA with decision logs is not refused"
    )]
    decision_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    result: Option<Answer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    decision: String,
    #[serde(default, deserialize_with = "present")]
    rule: Option<String>,
    #[serde(default, deserialize_with = "present")]
    approvers: Option<String>,
    #[serde(default, deserialize_with = "present")]
    group: Option<String>,
    #[serde(default, deserialize_with = "present")]
    rota: Option<String>,
    #[serde(default, deserialize_with = "present")]
    approver_count: Option<u8>,
}

fn owned_rule(rule: &str, owner: &Namespace) -> Result<RuleId, AdvisorFailure> {
    let rule = RuleId::parse(rule).map_err(|_| AdvisorFailure::Malformed)?;
    if rule.owner() == owner.as_str() {
        Ok(rule)
    } else {
        Err(AdvisorFailure::Malformed)
    }
}

/// Reads the body of a `200` answer.
///
/// `owner` is the owner every rule the advisor names must have.
///
/// # Errors
/// Returns [`AdvisorFailure::Malformed`] for every body that is not one of
/// the contract's answers. No other failure is returned, and no body is read
/// as "no objection" except `{"result":{"decision":"allow"}}`.
pub fn read_answer(body: &[u8], owner: &Namespace) -> Result<AdvisorVerdict, AdvisorFailure> {
    let document = parse(body, &ANSWER_LIMITS).map_err(|_| AdvisorFailure::Malformed)?;
    // Serde also accepts a struct as a positional sequence. Both the
    // envelope and the decision must be JSON objects on this wire.
    if !matches!(document.get("result"), Some(Value::Object(_))) {
        return Err(AdvisorFailure::Malformed);
    }
    let response: Response = from_value(&document).map_err(|_| AdvisorFailure::Malformed)?;
    let Answer {
        decision,
        rule,
        approvers,
        group,
        rota,
        approver_count,
    } = response.result.ok_or(AdvisorFailure::Malformed)?;
    match (
        decision.as_str(),
        rule,
        approvers.as_deref(),
        group,
        rota,
        approver_count,
    ) {
        ("allow", None, None, None, None, None) => Ok(AdvisorVerdict::NoObjection),
        ("deny", rule, None, None, None, None) => {
            let rule_id = match rule {
                Some(rule) => owned_rule(&rule, owner)?,
                None => {
                    RuleId::qualify(owner, UNNAMED_DENY).map_err(|_| AdvisorFailure::Malformed)?
                }
            };
            Ok(AdvisorVerdict::RestrictDeny { rule_id })
        }
        ("require_approval", Some(rule), Some(who), group, rota, Some(count)) => {
            let rule_id = owned_rule(&rule, owner)?;
            let approver_count = match count {
                1 => ApproverCount::One,
                2 => ApproverCount::Two,
                _ => return Err(AdvisorFailure::Malformed),
            };
            let approvers = match (who, group, rota) {
                // Two approvers are two people, and `self` is one.
                ("self", None, None) if approver_count == ApproverCount::One => Approvers::SelfUser,
                ("group", Some(group), Some(rota)) => Approvers::Group {
                    group: GroupName::parse(&group).map_err(|_| AdvisorFailure::Malformed)?,
                    rota: GroupName::parse(&rota).map_err(|_| AdvisorFailure::Malformed)?,
                },
                _ => return Err(AdvisorFailure::Malformed),
            };
            Ok(AdvisorVerdict::RestrictHold {
                rule_id,
                approvers,
                approver_count,
            })
        }
        _ => Err(AdvisorFailure::Malformed),
    }
}
