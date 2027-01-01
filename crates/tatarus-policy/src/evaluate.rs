//! The decision procedure: floor, team policy, holds, and the second
//! evaluation that keeps anyone from being asked in vain.
//!
//! Architecture specification, "How the stages compose" and "Rules that hold
//! everywhere" ("An error is a deny").
//!
//! Cedar's own authorizer has two behaviours this module does not rely on.
//! It skips a policy whose evaluation raises an error, so a forbid that fails
//! stops forbidding. And it reports a deny without saying whether a permit
//! would have matched. Here every stage is evaluated on its own, every
//! response must have one of two exact shapes, and one error anywhere denies
//! the request.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cedar_policy::{
    AuthorizationError, Authorizer, Decision as CedarDecision, Entities, EvaluationError, PolicyId,
    Request,
};
use tatarus_core::{ActionClass, Effect, Namespace, RuleId, TrustDomain};

use crate::approval::{ApproverCount, Approvers, CodeMode, Hold, HoldSpec};
use crate::bundle::{Bundle, BundleVersion, CATCH_ALL_ID, PlatformFloor, RuleKind, TeamPolicy};
use crate::decision::{
    Decision, Denial, DenialDetail, EvaluationErrorKind, Holds, PassTrace, Permit, RequestFault,
    RuleFailure, StageKind, StageTrace, Trace,
};
use crate::input::{DecisionInput, Prepared, Tool};
use crate::schema::PolicySchema;

/// Why a set of bundles cannot form a store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Two bundles were supplied for one namespace.
    #[error("two bundles were supplied for namespace `{0}`")]
    DuplicateTeam(Namespace),
    /// A team bundle was validated against another schema than the platform
    /// floor. Requests are checked against one schema, so a policy validated
    /// against another could read what a request does not carry.
    #[error("the bundle of namespace `{0}` was validated against another schema than the floor")]
    SchemaMismatch(Namespace),
}

/// The policy in force: the platform floor, one bundle per team, the one
/// schema all of them were validated against, and the one trust domain whose
/// principals they govern.
///
/// A store does not change. To publish a new bundle, build a new store and
/// replace the old one as a whole, so that no decision sees a floor of one
/// version beside a team policy that was checked against another.
///
/// The namespace in a SPIFFE ID (`/ns/<namespace>/sa/<service-account>`) has
/// a meaning only inside its trust domain: `spiffe://other.example/ns/finance/sa/x`
/// is not the finance team of this deployment. The store therefore decides
/// for the principals of its own trust domain and denies every other.
pub struct PolicyStore {
    trust_domain: TrustDomain,
    schema: PolicySchema,
    floor: PlatformFloor,
    teams: BTreeMap<Namespace, TeamPolicy>,
}

impl PolicyStore {
    /// Builds a store from loaded bundles, for the principals of one trust
    /// domain.
    ///
    /// # Errors
    /// Returns [`StoreError`] when two bundles belong to one namespace or a
    /// team bundle was validated against another schema than the floor.
    pub fn new(
        trust_domain: TrustDomain,
        floor: PlatformFloor,
        teams: impl IntoIterator<Item = TeamPolicy>,
    ) -> Result<Self, StoreError> {
        let schema = floor.0.schema().clone();
        let mut by_namespace = BTreeMap::new();
        for team in teams {
            let namespace = team.namespace().clone();
            if !team.bundle.schema().same_as(&schema) {
                return Err(StoreError::SchemaMismatch(namespace));
            }
            if by_namespace.insert(namespace.clone(), team).is_some() {
                return Err(StoreError::DuplicateTeam(namespace));
            }
        }
        Ok(Self {
            trust_domain,
            schema,
            floor,
            teams: by_namespace,
        })
    }

    /// The trust domain whose principals this store decides for.
    #[must_use]
    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    /// The schema every bundle of the store was validated against, and every
    /// request is checked against.
    #[must_use]
    pub fn schema(&self) -> &PolicySchema {
        &self.schema
    }

    /// The version of the platform floor.
    #[must_use]
    pub fn floor_version(&self) -> BundleVersion {
        self.floor.version()
    }

    /// The version of a team's bundle, or `None` when the store holds no
    /// bundle for the namespace.
    #[must_use]
    pub fn team_version(&self, namespace: &Namespace) -> Option<BundleVersion> {
        self.teams.get(namespace).map(TeamPolicy::version)
    }

    /// Iterates every loaded team namespace and its bundle version in deterministic order.
    pub fn team_versions(&self) -> impl Iterator<Item = (&Namespace, BundleVersion)> {
        self.teams
            .iter()
            .map(|(namespace, team)| (namespace, team.version()))
    }

    /// Whether the floor and every evaluated team bundle in `team_versions`
    /// still match the versions currently loaded in this store.
    ///
    /// Used by [`Permit::redeem`](crate::Permit::redeem) so a permit issued
    /// under an older policy snapshot cannot authorize dispatch after a floor
    /// or team policy update (`P1`).
    #[must_use]
    pub fn matches_versions(
        &self,
        floor: BundleVersion,
        team_versions: &[(Namespace, BundleVersion)],
    ) -> bool {
        self.floor.version() == floor
            && team_versions
                .iter()
                .all(|(namespace, version)| self.team_version(namespace) == Some(*version))
    }
}

impl fmt::Debug for PolicyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyStore")
            .field("trust_domain", &self.trust_domain)
            .field("floor", &self.floor)
            .field("teams", &self.teams.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// Decides one request.
///
/// The function returns a [`Decision`] and never an error: whatever goes
/// wrong is a [`Decision::Deny`] with the reason `policy_error`.
///
/// The steps, in order:
///
/// 1. The principal's trust domain must be the store's. Any other is denied.
///    The principal's namespace is taken from its SPIFFE ID. An ID without
///    one is denied.
/// 2. The request is built and checked against the schema. A failure is
///    denied.
/// 3. The applicable teams are the team of the principal's namespace and the
///    team of the resource's namespace. A team without a bundle is a deny.
/// 4. The floor's forbids, then each team's forbids and permits, are
///    evaluated. An evaluation error in any of them is a deny, even when
///    another rule would permit.
/// 5. A matching forbid without `@effect("require_approval")` is a deny. A
///    team none of whose permits match is a deny.
/// 6. With no rule holding the call, the answer is allow. The [`Permit`]
///    records the digest of the canonical form of `input`; see
///    [`Permit::covers`]. A request that has no canonical form is denied.
/// 7. Otherwise every stage is evaluated again as if each holding rule were
///    approved. Unless that gives a clean allow the request is denied now,
///    and nobody is asked for an approval that could not help.
///
/// A rule that holds the call for approval by `sub` itself (`@approvers
/// ("self")`) while `sub` is not a user is a deny with the reason
/// `policy_error`: nobody could resolve that ticket.
#[must_use]
pub fn evaluate(store: &PolicyStore, input: &DecisionInput) -> Decision {
    let mut trace = Trace {
        floor_version: store.floor.version(),
        team_versions: Vec::new(),
        passes: Vec::new(),
    };

    // The namespace of an ID is only meaningful inside its own trust domain.
    // Checked before the namespace is read, so that a principal of another
    // domain can never be mapped to a team of this one.
    if input.principal.id.trust_domain() != store.trust_domain.as_str() {
        return deny(DenialDetail::ForeignTrustDomain, None, trace);
    }
    let Some(principal_namespace) = input.principal.id.namespace() else {
        return deny(DenialDetail::PrincipalWithoutNamespace, None, trace);
    };

    let prepared = match Prepared::build(&store.schema, input, &principal_namespace) {
        Ok(prepared) => prepared,
        Err(detail) => return deny(detail, None, trace),
    };

    // A call from one namespace to a tool of another needs both teams: the
    // caller's team decides what its agents may do, and the owner's team
    // decides who may use its tools.
    let mut namespaces = vec![principal_namespace];
    if !namespaces.contains(&input.resource.namespace) {
        namespaces.push(input.resource.namespace.clone());
    }
    let mut teams = Vec::with_capacity(namespaces.len());
    let mut missing = None;
    for namespace in namespaces {
        match store.teams.get(&namespace) {
            Some(team) => {
                trace.team_versions.push((namespace, team.version()));
                teams.push(team);
            }
            None => {
                missing.get_or_insert(namespace);
            }
        }
    }
    if let Some(namespace) = missing {
        return deny(DenialDetail::NoBundle { namespace }, None, trace);
    }

    let call = Call {
        store,
        teams: &teams,
        prepared: &prepared,
        tool: &input.resource,
        outside_task: input.dispatch.is_some()
            && input.action == crate::PolicyAction::ToolsCall
            && !input.context.task_grant.covers_call()
            && (input.resource.effect != Effect::ReadOnly
                || !input.context.task_grant.clauses.is_empty()),
        sub_is_user: input.context.sub.as_user().is_some(),
    };
    // Only the user in `sub` can approve under `@approvers("self")`, so an
    // approval fact for such a rule does not count for any other subject.
    // Dropping it, instead of acting on it, keeps the hold in force and the
    // call a deny: adding an approval to a request never turns a deny into a
    // hold. The ticket for such a hold could not be resolved in the first
    // place, so a fact like this is not one a verified assertion produced.
    let mut approved = input.context.approved_rules.as_set().clone();
    if !call.sub_is_user {
        approved.retain(|rule| !call.is_self_approval(rule));
    }
    let approved = &approved;

    let verdict = match call.pass(approved) {
        Ok((pass, verdict)) => {
            trace.passes.push(pass);
            verdict
        }
        Err(detail) => return deny(detail, None, trace),
    };

    let holds = match verdict {
        Verdict::Deny(detail, rule) => return deny(detail, rule, trace),
        Verdict::Clean(rules) => return allow(input, rules, trace),
        Verdict::Held(holds) => holds,
    };

    // A ticket is opened for a request that a Permit could later be bound
    // to. A request without a canonical form could not be, so it is refused
    // now and nobody is asked.
    if input.digest().is_err() {
        return deny(
            DenialDetail::RequestInvalid(RequestFault::NotCanonical),
            None,
            trace,
        );
    }

    // "Nobody is asked in vain." For a bundle that passed the loader this
    // second evaluation always gives a clean allow: only an approval rule's
    // own clause can read the approvals. It is run all the same, because the
    // decision to open an approval should rest on an evaluation and not on a
    // property proved about another piece of code.
    let mut assumed: BTreeSet<RuleId> = approved.clone();
    assumed.extend(holds.iter().map(|hold| hold.rule.clone()));
    let second = match call.pass(&assumed) {
        Ok((pass, verdict)) => {
            trace.passes.push(pass);
            verdict
        }
        Err(detail) => return deny(detail, None, trace),
    };
    match second {
        Verdict::Deny(detail, rule) => deny(detail, rule, trace),
        Verdict::Held(still) => {
            let rule = still.into_iter().next().map(|hold| hold.rule);
            deny(DenialDetail::ApprovalDoesNotLiftHold, rule, trace)
        }
        Verdict::Clean(_) => {
            let mut holds = holds.into_iter();
            match holds.next() {
                Some(first) => Decision::RequireApproval(Holds::new(first, holds.collect(), trace)),
                // `Verdict::Held` is only built from a non-empty list. Should
                // that ever change, an empty hold set is not an allow.
                None => deny(DenialDetail::UnexpectedEngineResponse, None, trace),
            }
        }
    }
}

fn deny(detail: DenialDetail, rule: Option<RuleId>, trace: Trace) -> Decision {
    Decision::Deny(Denial::new(detail, rule, trace))
}

fn allow(input: &DecisionInput, rules: Vec<RuleId>, trace: Trace) -> Decision {
    // `judge` gives a clean verdict only when every applicable team has a
    // permit that matched, so `rules` is never empty here. It is checked all the
    // same: an allow that no permit stands behind would be a default allow, and
    // default deny should not rest on one check in another function.
    if rules.is_empty() {
        return deny(DenialDetail::UnexpectedEngineResponse, None, trace);
    }
    // The digest is what ties the permit to these arguments. Without one
    // there is no permit.
    let Ok(input_digest) = input.digest() else {
        return deny(
            DenialDetail::RequestInvalid(RequestFault::NotCanonical),
            None,
            trace,
        );
    };
    Decision::Allow(Permit::new(
        input.principal.id.clone(),
        input.action,
        input.resource.backend.clone(),
        input.resource.name.clone(),
        input_digest,
        rules,
        trace,
    ))
}

/// The outcome of one evaluation of every stage.
enum Verdict {
    /// The request is denied, with the rule that decided when there is one.
    Deny(DenialDetail, Option<RuleId>),
    /// Nothing denies, and these rules hold the call. Never empty, sorted by
    /// rule.
    Held(Vec<Hold>),
    /// Nothing denies or holds, and these permits matched. Sorted.
    Clean(Vec<RuleId>),
}

/// What one stage found, beyond what goes into the trace.
struct StageResult {
    trace: StageTrace,
    /// Satisfied forbids without `@effect("require_approval")`, sorted.
    plain_forbids: Vec<RuleId>,
    /// Satisfied approval rules, sorted by rule.
    holds: Vec<(RuleId, HoldSpec)>,
}

/// One request and the bundles that apply to it.
struct Call<'a> {
    store: &'a PolicyStore,
    teams: &'a [&'a TeamPolicy],
    prepared: &'a Prepared<'a>,
    tool: &'a Tool,
    outside_task: bool,
    /// Whether `sub` is a user, which decides whether a hold whose approver
    /// is `sub` can ever be resolved.
    sub_is_user: bool,
}

impl Call<'_> {
    /// Whether the rule is an approval rule of the floor or of an applicable
    /// team whose approver is the user in `sub`.
    fn is_self_approval(&self, rule: &RuleId) -> bool {
        (self.outside_task && rule.as_str() == "platform::outside-task-needs-approval")
            || self.store.floor.0.is_self_approval(rule)
            || self
                .teams
                .iter()
                .any(|team| team.bundle.is_self_approval(rule))
    }

    /// Evaluates every stage against one set of approvals.
    ///
    /// Every stage runs even after one of them has decided, so the trace
    /// shows everything that applies to the request. The cost is bounded by
    /// the size of at most three bundles.
    fn pass(&self, approved: &BTreeSet<RuleId>) -> Result<(PassTrace, Verdict), DenialDetail> {
        let request = self.prepared.request(&self.store.schema, approved)?;
        let entities = self.prepared.entities();

        let mut floor = run_stage(
            StageKind::FloorForbids,
            &self.store.floor.0,
            &request,
            entities,
        );
        // A deployment may supply its own floor, or still have a previously
        // signed one. A real dispatch must never omit the task hold. Keep the
        // same qualified rule, approval semantics and two-pass deny precedence.
        if self.outside_task {
            let rule = RuleId::parse("platform::outside-task-needs-approval")
                .map_err(|_| DenialDetail::UnexpectedEngineResponse)?;
            if !approved.contains(&rule) && !floor.trace.satisfied.contains(&rule) {
                floor.trace.satisfied.push(rule.clone());
                floor.trace.satisfied.sort();
                floor.holds.push((
                    rule,
                    HoldSpec {
                        approvers: Approvers::SelfUser,
                        approver_count: ApproverCount::One,
                        code_mode: CodeMode::Entry,
                    },
                ));
            }
        }
        let mut stages = vec![floor];
        let mut without_permit = None;
        for team in self.teams {
            stages.push(run_stage(
                StageKind::TeamForbids,
                &team.bundle,
                &request,
                entities,
            ));
            let permits = run_stage(StageKind::TeamPermits, &team.bundle, &request, entities);
            if permits.trace.satisfied.is_empty() {
                without_permit.get_or_insert_with(|| team.namespace().clone());
            }
            stages.push(permits);
        }

        let verdict = self.judge(&stages, without_permit);
        let trace = PassTrace {
            approved: approved.iter().cloned().collect(),
            stages: stages.into_iter().map(|stage| stage.trace).collect(),
        };
        Ok((trace, verdict))
    }

    /// Reads the verdict off the stage results. The order of the checks is
    /// the order of precedence: an error outranks a forbid, a forbid outranks
    /// a missing permit, and a hold counts only when nothing denies.
    fn judge(&self, stages: &[StageResult], without_permit: Option<Namespace>) -> Verdict {
        if stages.iter().any(|stage| stage.trace.unexpected_response) {
            return Verdict::Deny(DenialDetail::UnexpectedEngineResponse, None);
        }
        if let Some(failure) = stages.iter().flat_map(|stage| &stage.trace.errored).next() {
            return Verdict::Deny(
                DenialDetail::EvaluationError(failure.kind),
                Some(failure.rule.clone()),
            );
        }
        if let Some(rule) = stages.iter().flat_map(|stage| &stage.plain_forbids).next() {
            return Verdict::Deny(DenialDetail::Forbidden, Some(rule.clone()));
        }
        if let Some(namespace) = without_permit {
            return Verdict::Deny(DenialDetail::NoPermit { namespace }, None);
        }

        let mut holds: Vec<Hold> = stages
            .iter()
            .flat_map(|stage| &stage.holds)
            .map(|(rule, spec)| Hold {
                rule: rule.clone(),
                approvers: spec.approvers.clone(),
                approver_count: spec.approver_count,
                code_mode: self.code_mode(spec),
            })
            .collect();
        holds.sort_by(|a, b| a.rule.cmp(&b.rule));
        // Only the user in `sub` may approve under `@approvers("self")`. For
        // any other subject the ticket could never be resolved, and it would
        // take a slot of the tree's pending limit until it expired.
        if !self.sub_is_user
            && let Some(hold) = holds
                .iter()
                .find(|hold| hold.approvers == Approvers::SelfUser)
        {
            return Verdict::Deny(
                DenialDetail::SelfApprovalWithoutUser,
                Some(hold.rule.clone()),
            );
        }
        if !holds.is_empty() {
            return Verdict::Held(holds);
        }

        let mut permits: Vec<RuleId> = stages
            .iter()
            .filter(|stage| stage.trace.kind == StageKind::TeamPermits)
            .flat_map(|stage| stage.trace.satisfied.iter().cloned())
            .collect();
        permits.sort();
        Verdict::Clean(permits)
    }

    /// The code mode for a hold on this call.
    ///
    /// Architecture specification, "Why the signature can be trusted": "The
    /// platform floor requires entry mode for every financial transaction,
    /// every destructive call and every call that needs a second approver."
    /// The rule's own annotation can ask for entry mode and cannot lower it.
    fn code_mode(&self, spec: &HoldSpec) -> CodeMode {
        let entry_required = self
            .tool
            .classes
            .contains(ActionClass::FinancialTransaction)
            || self.tool.effect == Effect::Destructive
            || spec.approver_count == ApproverCount::Two;
        if entry_required {
            CodeMode::Entry
        } else {
            spec.code_mode
        }
    }
}

/// Evaluates the forbids or the permits of one bundle and checks that Cedar's
/// answer has one of the shapes expected for that stage.
///
/// For forbids, the policy set holds one extra unconditional permit. The
/// expected answers are: allow, decided by that permit alone (no forbid is
/// satisfied); or deny, decided by a non-empty set of the bundle's forbids.
///
/// For permits the expected answers are: allow, decided by a non-empty set of
/// the bundle's permits; or deny, decided by nothing.
///
/// Any other answer marks the stage as unexpected, which denies the request.
fn run_stage(
    kind: StageKind,
    bundle: &Bundle,
    request: &Request,
    entities: &Entities,
) -> StageResult {
    let policies = match kind {
        StageKind::FloorForbids | StageKind::TeamForbids => bundle.forbids(),
        StageKind::TeamPermits => bundle.permits(),
    };
    let response = Authorizer::new().is_authorized(request, policies, entities);
    let diagnostics = response.diagnostics();

    let mut unexpected = false;
    let mut errored = Vec::new();
    for error in diagnostics.errors() {
        match error {
            AuthorizationError::PolicyEvaluationError(error) => {
                match bundle.rule(error.policy_id()) {
                    Some((rule, _)) => errored.push(RuleFailure {
                        rule: rule.clone(),
                        kind: error_kind(error.inner()),
                    }),
                    None => unexpected = true,
                }
            }
        }
    }
    errored.sort_by(|a, b| a.rule.cmp(&b.rule));

    let deciding: Vec<&PolicyId> = diagnostics.reason().collect();
    let mut satisfied = Vec::new();
    let mut plain_forbids = Vec::new();
    let mut holds = Vec::new();

    match (kind, response.decision()) {
        (StageKind::FloorForbids | StageKind::TeamForbids, CedarDecision::Allow) => {
            let by_catch_all_alone = match deciding.as_slice() {
                [only] => AsRef::<str>::as_ref(*only) == CATCH_ALL_ID,
                [] | [_, _, ..] => false,
            };
            if !by_catch_all_alone {
                unexpected = true;
            }
        }
        (StageKind::FloorForbids | StageKind::TeamForbids, CedarDecision::Deny) => {
            if deciding.is_empty() {
                unexpected = true;
            }
            for id in deciding {
                match bundle.rule(id) {
                    Some((rule, RuleKind::Forbid)) => {
                        satisfied.push(rule.clone());
                        plain_forbids.push(rule.clone());
                    }
                    Some((rule, RuleKind::Hold(spec))) => {
                        satisfied.push(rule.clone());
                        holds.push((rule.clone(), spec.clone()));
                    }
                    Some((_, RuleKind::Permit)) | None => unexpected = true,
                }
            }
        }
        (StageKind::TeamPermits, CedarDecision::Allow) => {
            if deciding.is_empty() {
                unexpected = true;
            }
            for id in deciding {
                match bundle.rule(id) {
                    Some((rule, RuleKind::Permit)) => satisfied.push(rule.clone()),
                    Some((_, RuleKind::Forbid | RuleKind::Hold(_))) | None => unexpected = true,
                }
            }
        }
        (StageKind::TeamPermits, CedarDecision::Deny) => {
            if !deciding.is_empty() {
                unexpected = true;
            }
        }
    }
    satisfied.sort();
    plain_forbids.sort();
    holds.sort_by(|a, b| a.0.cmp(&b.0));

    StageResult {
        trace: StageTrace {
            kind,
            owner: bundle.owner().clone(),
            version: bundle.version(),
            satisfied,
            errored,
            unexpected_response: unexpected,
        },
        plain_forbids,
        holds,
    }
}

/// Reduces a Cedar evaluation error to its kind. The message is dropped: it
/// can quote values from the request, and the kind is written to receipts.
fn error_kind(error: &EvaluationError) -> EvaluationErrorKind {
    match error {
        EvaluationError::EntityDoesNotExist(_) => EvaluationErrorKind::EntityDoesNotExist,
        EvaluationError::EntityAttrDoesNotExist(_) | EvaluationError::RecordAttrDoesNotExist(_) => {
            EvaluationErrorKind::AttributeDoesNotExist
        }
        EvaluationError::TypeError(_) => EvaluationErrorKind::TypeError,
        EvaluationError::IntegerOverflow(_) => EvaluationErrorKind::IntegerOverflow,
        EvaluationError::FailedExtensionFunctionLookup(_)
        | EvaluationError::WrongNumArguments(_)
        | EvaluationError::FailedExtensionFunctionExecution(_) => {
            EvaluationErrorKind::ExtensionFunction
        }
        EvaluationError::RecursionLimit(_) => EvaluationErrorKind::RecursionLimit,
        EvaluationError::UnlinkedSlot(_) | EvaluationError::NonValue(_) => {
            EvaluationErrorKind::Internal
        }
    }
}

#[cfg(test)]
mod tests {
    //! Tests that need a bundle the loader would refuse. They show that the
    //! evaluator denies on its own, without relying on the loader's checks.
    //! The decision table and the other tests of the public interface are in
    //! the `tests` directory.

    use super::*;
    use crate::approval::{Approvers, VerifiedApprovals};
    use crate::bundle::{ANNOTATION_SEMANTICS, BundleSource};
    use crate::decision::explain;
    use crate::input::{CallContext, PolicyAction, Principal};
    use crate::schema::BASE_SCHEMA;
    use serde_json::json;
    use std::collections::BTreeSet;
    use tatarus_core::{
        ActionClasses, AutonomyLevel, BackendName, EnforcementMode, KeyCustody, Reason, SpiffeId,
        Subject, TaintFlags, TaintView, ToolName, TrustTier,
    };

    const PERMIT: &str =
        r#"permit (principal, action == Tatarus::Action::"tools/call", resource);"#;

    fn schema() -> PolicySchema {
        PolicySchema::parse(
            &BASE_SCHEMA
                .replace("input: {},", "input: { amount_usd?: decimal },")
                .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },"),
        )
        .unwrap()
    }

    fn input() -> DecisionInput {
        DecisionInput {
            dispatch: None,
            principal: Principal {
                id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
                entry: BackendName::parse("refund-bot").unwrap(),
                trust_tier: TrustTier::new(1).unwrap(),
                autonomy_level: AutonomyLevel::L3,
            },
            action: PolicyAction::ToolsCall,
            resource: Tool {
                namespace: Namespace::parse("finance").unwrap(),
                backend: BackendName::parse("erp").unwrap(),
                name: ToolName::parse("issue_refund").unwrap(),
                classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
                effect: Effect::Additive,
                server_trust_tier: TrustTier::new(1).unwrap(),
                agentic: false,
            },
            context: CallContext {
                sub: Subject::parse("usr_3f9a1c2b7d4e5f60").unwrap(),
                scope: BTreeSet::new(),
                tree: TaintView::Known(TaintFlags::CLEAN),
                input: json!({}),
                arg_zones: json!({}),
                task_grant: Default::default(),
                record_in_task_scope: true,
                mode: EnforcementMode::Gateway,
                high_assurance: false,
                hops_left: 2,
                key_custody: KeyCustody::Hardware,
                approved_rules: VerifiedApprovals::none(),
            },
        }
    }

    fn trace_of(store: &PolicyStore) -> Trace {
        Trace {
            floor_version: store.floor.version(),
            team_versions: Vec::new(),
            passes: Vec::new(),
        }
    }

    #[test]
    fn an_allow_with_no_permit_behind_it_is_a_deny() {
        // `judge` cannot give this verdict for a store the loader built. The
        // allow checks anyway, so that default deny does not rest on one check.
        let store = store(&[], &[("allow-all", RuleKind::Permit, PERMIT)]);
        let decision = allow(&input(), Vec::new(), trace_of(&store));
        assert!(
            matches!(
                denial(&decision).detail(),
                DenialDetail::UnexpectedEngineResponse
            ),
            "{decision:?}"
        );
    }

    #[test]
    fn an_allow_with_a_permit_behind_it_is_an_allow() {
        let store = store(&[], &[("allow-all", RuleKind::Permit, PERMIT)]);
        let rules = vec![RuleId::parse("finance::allow-all").unwrap()];
        let decision = allow(&input(), rules, trace_of(&store));
        assert!(matches!(decision, Decision::Allow(_)), "{decision:?}");
    }

    fn hold() -> RuleKind {
        RuleKind::Hold(HoldSpec {
            approvers: Approvers::SelfUser,
            approver_count: ApproverCount::One,
            code_mode: CodeMode::Compare,
        })
    }

    fn store(floor: &[(&str, RuleKind, &str)], team: &[(&str, RuleKind, &str)]) -> PolicyStore {
        let schema = schema();
        PolicyStore::new(
            TrustDomain::parse("prod.example").unwrap(),
            PlatformFloor::unchecked(&schema, floor),
            [TeamPolicy::unchecked("finance", &schema, team)],
        )
        .unwrap()
    }

    fn denial(decision: &Decision) -> &Denial {
        match decision {
            Decision::Deny(denial) => denial,
            Decision::Allow(_) | Decision::RequireApproval(_) => {
                panic!("expected deny: {decision:?}")
            }
        }
    }

    fn rule(id: &str) -> RuleId {
        RuleId::parse(id).unwrap()
    }

    #[test]
    fn a_rule_that_needs_two_approvers_holds_in_entry_mode_whatever_its_spec_says() {
        // The loader raises the mode of such a rule to entry. The evaluator
        // raises it again, so that a rule that got past the loader cannot
        // ask for the weaker mode.
        let two_with_compare = RuleKind::Hold(HoldSpec {
            approvers: Approvers::Group {
                group: tatarus_core::GroupName::parse("finance-leads").unwrap(),
                rota: tatarus_core::GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::Two,
            code_mode: CodeMode::Compare,
        });
        let text = r#"forbid (principal, action, resource)
            unless { context.approved_rules.contains("finance::two") };"#;
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("two", two_with_compare, text),
            ],
        );
        match evaluate(&store, &input()) {
            Decision::RequireApproval(holds) => {
                assert_eq!(holds.first().code_mode(), CodeMode::Entry);
            }
            other @ (Decision::Allow(_) | Decision::Deny(_)) => panic!("expected holds: {other:?}"),
        }
    }

    #[test]
    fn the_unchecked_fixture_allows_when_nothing_is_wrong() {
        let store = store(&[], &[("allow", RuleKind::Permit, PERMIT)]);
        assert!(matches!(evaluate(&store, &input()), Decision::Allow(_)));
    }

    #[test]
    fn a_forbid_that_reads_a_missing_attribute_is_a_deny() {
        // The loader refuses this forbid, because it reads an optional
        // attribute without a guard. Cedar's default for it: the request has
        // no amount, the read raises an error, the forbid is skipped, the
        // permit matches, and the answer is allow.
        let unguarded = r#"forbid (principal, action, resource)
            when { context.input.amount_usd.greaterThan(decimal("500.0000")) };"#;
        for (floor, team, failing) in [
            (
                vec![("unguarded", RuleKind::Forbid, unguarded)],
                vec![("allow", RuleKind::Permit, PERMIT)],
                "platform::unguarded",
            ),
            (
                vec![],
                vec![
                    ("allow", RuleKind::Permit, PERMIT),
                    ("unguarded", RuleKind::Forbid, unguarded),
                ],
                "finance::unguarded",
            ),
        ] {
            let decision = evaluate(&store(&floor, &team), &input());
            let denial = denial(&decision);
            assert_eq!(denial.reason(), Reason::PolicyError);
            assert_eq!(
                denial.detail(),
                &DenialDetail::EvaluationError(EvaluationErrorKind::AttributeDoesNotExist)
            );
            assert_eq!(denial.deciding_rule(), Some(&rule(failing)));
        }
    }

    #[test]
    fn a_type_error_in_a_permit_is_a_deny_even_though_another_permit_matches() {
        // The validator refuses the comparison of a string with a number.
        // Cedar's default: the permit is skipped and the other one allows.
        let broken = r#"permit (principal, action, resource) when { context.sub < 3 };"#;
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("broken", RuleKind::Permit, broken),
            ],
        );
        let decision = evaluate(&store, &input());
        let denial = denial(&decision);
        assert_eq!(
            denial.detail(),
            &DenialDetail::EvaluationError(EvaluationErrorKind::TypeError)
        );
        assert_eq!(denial.deciding_rule(), Some(&rule("finance::broken")));
    }

    #[test]
    fn a_failing_extension_call_is_a_deny() {
        let broken =
            r#"forbid (principal, action, resource) when { decimal("x") == decimal("1.0") };"#;
        let store = store(
            &[("broken", RuleKind::Forbid, broken)],
            &[("allow", RuleKind::Permit, PERMIT)],
        );
        let decision = evaluate(&store, &input());
        assert_eq!(
            denial(&decision).detail(),
            &DenialDetail::EvaluationError(EvaluationErrorKind::ExtensionFunction)
        );
    }

    #[test]
    fn a_hold_that_its_own_approval_does_not_lift_is_a_deny_and_nobody_is_asked() {
        // The loader refuses an approval rule without its own clause. Without
        // the second evaluation the call would be reported as "require
        // approval" for ever: each approval leads to the same hold again.
        for clause in [
            "",
            r#"unless { context.approved_rules.contains("finance::other") }"#,
        ] {
            let stuck = format!("forbid (principal, action, resource) {clause};");
            let store = store(
                &[],
                &[
                    ("allow", RuleKind::Permit, PERMIT),
                    ("stuck", hold(), &stuck),
                ],
            );
            let decision = evaluate(&store, &input());
            assert_eq!(explain(&decision).passes.len(), 2);
            let denial = denial(&decision);
            assert_eq!(denial.reason(), Reason::PolicyError);
            assert_eq!(denial.detail(), &DenialDetail::ApprovalDoesNotLiftHold);
            assert_eq!(denial.deciding_rule(), Some(&rule("finance::stuck")));
        }
    }

    const HOLD: &str = r#"forbid (principal, action, resource)
        unless { context.approved_rules.contains("finance::hold") };"#;

    #[test]
    fn a_forbid_that_an_approval_would_trigger_is_a_deny_before_anyone_is_asked() {
        // The loader refuses a plain forbid that reads the approvals.
        let trap = r#"forbid (principal, action, resource)
            when { context.approved_rules.contains("finance::hold") };"#;
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("hold", hold(), HOLD),
                ("trap", RuleKind::Forbid, trap),
            ],
        );
        let decision = evaluate(&store, &input());
        assert_eq!(explain(&decision).passes.len(), 2);
        let denial = denial(&decision);
        assert_eq!(denial.reason(), Reason::PolicyDenied);
        assert_eq!(denial.detail(), &DenialDetail::Forbidden);
        assert_eq!(denial.deciding_rule(), Some(&rule("finance::trap")));
    }

    #[test]
    fn a_permit_that_an_approval_would_withdraw_is_a_deny_before_anyone_is_asked() {
        let fickle = r#"permit (principal, action, resource)
            unless { context.approved_rules.contains("finance::hold") };"#;
        let store = store(
            &[],
            &[("fickle", RuleKind::Permit, fickle), ("hold", hold(), HOLD)],
        );
        let decision = evaluate(&store, &input());
        assert_eq!(explain(&decision).passes.len(), 2);
        assert!(matches!(
            denial(&decision).detail(),
            DenialDetail::NoPermit { .. }
        ));
    }

    #[test]
    fn an_error_that_only_an_approval_would_cause_is_a_deny_before_anyone_is_asked() {
        let fragile = r#"forbid (principal, action, resource)
            when { context.approved_rules.contains("finance::hold") && context.sub < 3 };"#;
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("hold", hold(), HOLD),
                ("fragile", RuleKind::Forbid, fragile),
            ],
        );
        let decision = evaluate(&store, &input());
        assert_eq!(explain(&decision).passes.len(), 2);
        assert_eq!(denial(&decision).reason(), Reason::PolicyError);
    }

    #[test]
    fn a_well_formed_hold_from_the_same_fixture_is_require_approval() {
        // The control for the tests above.
        let store = store(
            &[],
            &[("allow", RuleKind::Permit, PERMIT), ("hold", hold(), HOLD)],
        );
        let decision = evaluate(&store, &input());
        let Decision::RequireApproval(holds) = &decision else {
            panic!("expected holds: {decision:?}");
        };
        assert_eq!(holds.count(), 1);
        assert_eq!(holds.first().rule(), &rule("finance::hold"));
    }

    #[test]
    fn a_permit_filed_among_the_forbids_is_an_unexpected_response_and_a_deny() {
        // If a permit ever reached the forbid set, Cedar would answer allow
        // with two deciding policies. The evaluator accepts an allow from
        // that set only when the catch-all permit alone decided it.
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("misfiled", RuleKind::Forbid, PERMIT),
            ],
        );
        let decision = evaluate(&store, &input());
        let denial = denial(&decision);
        assert_eq!(denial.reason(), Reason::PolicyError);
        assert_eq!(denial.detail(), &DenialDetail::UnexpectedEngineResponse);
        assert!(explain(&decision).passes[0].stages[1].unexpected_response);
    }

    #[test]
    fn a_forbid_filed_among_the_permits_is_an_unexpected_response_and_a_deny() {
        let forbid = "forbid (principal, action, resource);";
        let store = store(
            &[],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("misfiled", RuleKind::Permit, forbid),
            ],
        );
        let decision = evaluate(&store, &input());
        assert_eq!(
            denial(&decision).detail(),
            &DenialDetail::UnexpectedEngineResponse
        );
        assert!(explain(&decision).passes[0].stages[2].unexpected_response);
    }

    #[test]
    fn a_store_can_be_shared_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PolicyStore>();
        assert_send_sync::<Decision>();
    }

    #[test]
    fn a_loaded_floor_and_an_unchecked_team_share_one_schema_check() {
        // `PolicyStore::new` compares schemas for unchecked bundles too.
        let schema = schema();
        let other = PolicySchema::parse(BASE_SCHEMA).unwrap();
        let floor = PlatformFloor::load(&BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: &schema,
            policies: "",
        })
        .unwrap();
        let team = TeamPolicy::unchecked("finance", &other, &[]);
        assert!(matches!(
            PolicyStore::new(TrustDomain::parse("prod.example").unwrap(), floor, [team]),
            Err(StoreError::SchemaMismatch(_))
        ));
    }
}
