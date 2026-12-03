//! Gate 5 composition (spec: *Authorization and policy*, "Composition").
//!
//! 1. **Platform floor** (forbid-only). A plain `forbid` match is a final
//!    denial; a match of an approval rule is collected as a hold.
//! 2. **Team policy.** No `permit` = deny. A plain team `forbid` = deny. Team
//!    approval rules are collected as holds.
//! 3. **Nobody asked in vain.** If any holds were collected, both sets are
//!    evaluated again as if every holding rule were approved. Anything other
//!    than a clean allow denies *now*, so no approver is asked to approve a
//!    call that would be refused anyway.
//! 4. **Advisor** (restrict-only), only when Cedar would allow. It can deny,
//!    add a hold, or be unavailable (503). It can never grant.
//!
//! Any evaluation error anywhere is a denial with `policy_error`. Cedar by
//! itself *skips* a policy whose evaluation errors; for a `forbid` that fails
//! open. This module therefore never reads a Cedar decision without first
//! checking its error diagnostics.

use std::collections::BTreeSet;

use cedar_policy::{
    Authorizer, Context, Entities, EntityId, EntityTypeName, EntityUid, PolicyId, PolicySet,
    Request,
};
use serde_json::{Map, Value as Json};
use tatarus_canon::{Object, Value};

use crate::advisor::{Advisor, AdvisorOutcome};
use crate::bundle::{PolicyBundle, RuleKind};
use crate::convert::{ConvertError, to_cedar_json};
use crate::decision::{
    Decision, DenyReason, Dependency, Hold, HoldSource, PolicyErrorKind, RuleId,
};
use crate::lint::APPROVED_RULES_ATTR;

/// A Cedar entity reference: `Type::"id"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityRef {
    /// Entity type, for example `User`, `Agent`, `Tool`, `Action`.
    pub type_name: String,
    /// Entity id.
    pub id: String,
}

impl EntityRef {
    /// Convenience constructor.
    #[must_use]
    pub fn new(type_name: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            type_name: type_name.into(),
            id: id.into(),
        }
    }

    fn to_uid(&self) -> Option<EntityUid> {
        let ty = EntityTypeName::from_str_checked(&self.type_name)?;
        Some(EntityUid::from_type_name_and_id(
            ty,
            EntityId::new(&self.id),
        ))
    }

    fn to_json(&self) -> Json {
        let mut m = Map::new();
        m.insert("type".to_owned(), Json::from(self.type_name.clone()));
        m.insert("id".to_owned(), Json::from(self.id.clone()));
        Json::Object(m)
    }
}

trait FromStrChecked: Sized {
    fn from_str_checked(text: &str) -> Option<Self>;
}

impl FromStrChecked for EntityTypeName {
    /// Only plain (optionally `::`-namespaced) identifiers: a type name never
    /// comes from request data, but refusing anything else keeps it that way.
    fn from_str_checked(text: &str) -> Option<Self> {
        if !text.split("::").all(crate::rules::is_identifier) {
            return None;
        }
        <Self as std::str::FromStr>::from_str(text).ok()
    }
}

/// An entity with attributes, for relationship-style rules
/// (`resource.owner == principal`).
#[derive(Debug, Clone, PartialEq)]
pub struct EntityRecord {
    /// The entity.
    pub uid: EntityRef,
    /// Attributes.
    pub attrs: Object,
    /// Parents (`in` hierarchy).
    pub parents: Vec<EntityRef>,
}

/// Everything gate 5 decides on. The Engine builds it from verified facts:
/// principal = the `sub` user (or agent on two-legged flows), the current
/// actor and taint go in `context`; tool arguments go in `context.input`
/// (spec: "Policy decides on sub, current actor, scope only").
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyInput {
    /// The principal.
    pub principal: EntityRef,
    /// The action, for example `Action::"call_tool"`.
    pub action: EntityRef,
    /// The resource, for example `Tool::"payments.transfer"`.
    pub resource: EntityRef,
    /// Context record. Must not contain `approved_rules`.
    pub context: Object,
    /// Entities referenced by policies.
    pub entities: Vec<EntityRecord>,
}

/// Rule ids whose approval the Engine has verified for *this exact request*
/// (WebAuthn assertion over the approval digest `H`, checked against the
/// approver registry). The only source of approval facts in policy context;
/// construct it only from the approval verifier's output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedApprovals(BTreeSet<RuleId>);

impl VerifiedApprovals {
    /// No approvals.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// From verified rule ids.
    #[must_use]
    pub fn from_verified(rules: impl IntoIterator<Item = RuleId>) -> Self {
        Self(rules.into_iter().collect())
    }

    /// Whether `rule` is approved.
    #[must_use]
    pub fn contains(&self, rule: &RuleId) -> bool {
        self.0.contains(rule)
    }

    fn with(&self, extra: impl IntoIterator<Item = RuleId>) -> Self {
        let mut all = self.0.clone();
        all.extend(extra);
        Self(all)
    }
}

/// Result of evaluating one Cedar set.
enum SetResult {
    /// Allowed; matching permits.
    Allow(Vec<RuleId>),
    /// A plain forbid matched.
    Forbidden(RuleId),
    /// Only approval rules matched; whether a permit also matched is unknown
    /// until they are treated as approved.
    Held(Vec<Hold>),
    /// Nothing permitted.
    NoPermit,
}

/// Evaluates `input` against `bundle`.
///
/// `approvals` are the Engine-verified approvals for this request (empty on
/// first evaluation). `advisor` is consulted only when Cedar would allow.
#[must_use]
pub fn evaluate(
    bundle: &PolicyBundle,
    input: &PolicyInput,
    approvals: &VerifiedApprovals,
    advisor: &mut dyn Advisor,
) -> Decision {
    match evaluate_cedar(bundle, input, approvals) {
        Ok(CedarOutcome::Final(decision)) => decision,
        Ok(CedarOutcome::Allow {
            deciding_rule,
            holds,
        }) => {
            let mut holds = holds;
            match advisor.advise(input, approvals) {
                AdvisorOutcome::NoObjection => {}
                AdvisorOutcome::Deny { rule } => {
                    return Decision::deny(DenyReason::AdvisorDenied, rule);
                }
                AdvisorOutcome::RequireApproval(hold) => {
                    // Only the advisor's own namespace can be lifted by approval.
                    if !approvals.contains(&hold.rule_id) {
                        holds.insert(hold);
                    }
                }
                AdvisorOutcome::Invalid => return Decision::error(PolicyErrorKind::AdvisorAnswer),
                AdvisorOutcome::Unavailable => {
                    return Decision::Unavailable {
                        dependency: Dependency::Advisor,
                    };
                }
            }
            if holds.is_empty() {
                Decision::Allow { deciding_rule }
            } else {
                Decision::RequireApproval {
                    holds: holds.into_iter().collect(),
                }
            }
        }
        Err(kind) => Decision::error(kind),
    }
}

enum CedarOutcome {
    /// Denied (or errored) by Cedar.
    Final(Decision),
    /// Cedar allows once `holds` are approved (none: allows now).
    Allow {
        deciding_rule: RuleId,
        holds: BTreeSet<Hold>,
    },
}

fn evaluate_cedar(
    bundle: &PolicyBundle,
    input: &PolicyInput,
    approvals: &VerifiedApprovals,
) -> Result<CedarOutcome, PolicyErrorKind> {
    if input.context.contains_key(APPROVED_RULES_ATTR) {
        return Err(PolicyErrorKind::ReservedContextKey);
    }
    let prepared = Prepared::new(bundle, input)?;
    let mut holds = BTreeSet::new();

    // 1. Floor: forbid-only. No permit lives here, so a Cedar "deny" with no
    //    determining policy just means the floor has no objection.
    match prepared.run(bundle, &bundle.floor, approvals, HoldSource::Floor)? {
        SetResult::Forbidden(rule) => {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::PolicyDenied,
                Some(rule),
            )));
        }
        SetResult::Held(h) => holds.extend(h),
        SetResult::NoPermit | SetResult::Allow(_) => {}
    }
    // 2. Team.
    let team = prepared.run(bundle, &bundle.team, approvals, HoldSource::Team)?;
    let deciding_rule = match team {
        SetResult::Forbidden(rule) => {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::PolicyDenied,
                Some(rule),
            )));
        }
        SetResult::NoPermit => {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::NoPermit,
                None,
            )));
        }
        SetResult::Allow(permits) => permits.into_iter().next(),
        SetResult::Held(h) => {
            holds.extend(h);
            None
        }
    };

    if holds.is_empty() {
        let Some(rule) = deciding_rule else {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::NoPermit,
                None,
            )));
        };
        return Ok(CedarOutcome::Allow {
            deciding_rule: rule,
            holds,
        });
    }

    // 3. Nobody asked in vain: with every holding rule approved, the request
    //    must be a clean allow, or it is refused now.
    let assumed = approvals.with(holds.iter().map(|h| h.rule_id.clone()));
    let floor_again = prepared.run(bundle, &bundle.floor, &assumed, HoldSource::Floor)?;
    match floor_again {
        SetResult::Forbidden(rule) => {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::PolicyDenied,
                Some(rule),
            )));
        }
        SetResult::Held(still) => {
            return Ok(CedarOutcome::Final(Decision::deny(
                DenyReason::PolicyDenied,
                still.into_iter().next().map(|h| h.rule_id),
            )));
        }
        SetResult::NoPermit | SetResult::Allow(_) => {}
    }
    match prepared.run(bundle, &bundle.team, &assumed, HoldSource::Team)? {
        SetResult::Allow(permits) => {
            let Some(rule) = permits.into_iter().next() else {
                return Ok(CedarOutcome::Final(Decision::deny(
                    DenyReason::NoPermit,
                    None,
                )));
            };
            Ok(CedarOutcome::Allow {
                deciding_rule: rule,
                holds,
            })
        }
        SetResult::Forbidden(rule) => Ok(CedarOutcome::Final(Decision::deny(
            DenyReason::PolicyDenied,
            Some(rule),
        ))),
        // A hold that approval does not lift (its release clause is wrong)
        // would ask forever: deny now.
        SetResult::Held(still) => Ok(CedarOutcome::Final(Decision::deny(
            DenyReason::PolicyDenied,
            still.into_iter().next().map(|h| h.rule_id),
        ))),
        SetResult::NoPermit => Ok(CedarOutcome::Final(Decision::deny(
            DenyReason::NoPermit,
            None,
        ))),
    }
}

/// Request parts that do not depend on approvals, converted once.
struct Prepared {
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    context: Map<String, Json>,
    entities: Entities,
}

impl Prepared {
    fn new(bundle: &PolicyBundle, input: &PolicyInput) -> Result<Self, PolicyErrorKind> {
        let principal = input.principal.to_uid().ok_or(PolicyErrorKind::Request)?;
        let action = input.action.to_uid().ok_or(PolicyErrorKind::Request)?;
        let resource = input.resource.to_uid().ok_or(PolicyErrorKind::Request)?;
        let context = match to_cedar_json(
            &Value::Object(input.context.clone()),
            "",
            &bundle.decimal_paths,
        ) {
            Ok(Json::Object(map)) => map,
            Ok(_) | Err(ConvertError::Null | ConvertError::ReservedName | ConvertError::Number) => {
                return Err(PolicyErrorKind::Conversion);
            }
        };
        let mut records = Vec::with_capacity(input.entities.len());
        for record in &input.entities {
            let attrs = to_cedar_json(&Value::Object(record.attrs.clone()), "", &BTreeSet::new())
                .map_err(|_| PolicyErrorKind::Conversion)?;
            let mut m = Map::new();
            m.insert("uid".to_owned(), record.uid.to_json());
            m.insert("attrs".to_owned(), attrs);
            m.insert(
                "parents".to_owned(),
                Json::Array(record.parents.iter().map(EntityRef::to_json).collect()),
            );
            records.push(Json::Object(m));
        }
        let entities = Entities::from_json_value(Json::Array(records), None)
            .map_err(|_| PolicyErrorKind::Conversion)?;
        Ok(Self {
            principal,
            action,
            resource,
            context,
            entities,
        })
    }

    fn run(
        &self,
        bundle: &PolicyBundle,
        set: &PolicySet,
        approvals: &VerifiedApprovals,
        source: HoldSource,
    ) -> Result<SetResult, PolicyErrorKind> {
        let mut context = self.context.clone();
        context.insert(
            APPROVED_RULES_ATTR.to_owned(),
            Json::Array(approvals.0.iter().map(|r| Json::from(r.as_str())).collect()),
        );
        let context = Context::from_json_value(Json::Object(context), None)
            .map_err(|_| PolicyErrorKind::Conversion)?;
        let request = Request::new(
            self.principal.clone(),
            self.action.clone(),
            self.resource.clone(),
            context,
            None,
        )
        .map_err(|_| PolicyErrorKind::Request)?;
        let response = Authorizer::new().is_authorized(&request, set, &self.entities);
        // Fail closed: Cedar skips erroring policies; we refuse to.
        if response.diagnostics().errors().next().is_some() {
            return Err(PolicyErrorKind::Evaluation);
        }
        let mut determining: Vec<&PolicyId> = response.diagnostics().reason().collect();
        determining.sort_by_key(|id| id.to_string());
        let mut permits = Vec::new();
        let mut holds = Vec::new();
        for id in determining {
            // Every policy in a loaded set has metadata; anything else is an
            // internal inconsistency and must not be read as "no objection".
            let meta = bundle.meta(id).ok_or(PolicyErrorKind::Evaluation)?;
            match &meta.kind {
                RuleKind::Forbid => return Ok(SetResult::Forbidden(meta.id.clone())),
                RuleKind::Hold {
                    approvers,
                    min_approvers,
                } => holds.push(Hold {
                    rule_id: meta.id.clone(),
                    approvers: approvers.clone(),
                    min_approvers: *min_approvers,
                    source,
                }),
                RuleKind::Permit => permits.push(meta.id.clone()),
            }
        }
        Ok(match response.decision() {
            cedar_policy::Decision::Allow => SetResult::Allow(permits),
            cedar_policy::Decision::Deny if !holds.is_empty() => SetResult::Held(holds),
            cedar_policy::Decision::Deny => SetResult::NoPermit,
        })
    }
}
