//! The decision procedure: floor, team policy, holds, and the second
//! evaluation that keeps anyone from being asked in vain.
//!
//! Architecture specification, "How the stages compose" and "Rules that hold
//! everywhere" ("An error is a deny").
//!
//! Cedar's own authorizer has two behaviours this module does not rely on.
//! It skips a policy whose evaluation raises an error, so a forbid that fails
//! stops forbidding. And it reports a deny without saying whether a permit
//! would have matched. Here every stage is read on its own, every response
//! must have one of a few exact shapes, and one error anywhere denies the
//! request.
//!
//! # What is built when
//!
//! Everything that depends only on the signed bundles is built once, when the
//! bundles are loaded and the [`PolicyStore`] is built, and is kept in the
//! store: each bundle's policies, validated against the schema by the loader;
//! the schema's action entities; one compiled policy set per team, holding
//! the floor's rules and the team's rules together; and the authorizer. A
//! request builds only what is its own: its principal and tool entities,
//! added to a copy of the action entities and checked against the schema,
//! the context, and one Cedar request per pass, checked against the schema.
//! The context's argument records are translated once per decision and the
//! approvals that a pass assumes are added to them, so the second pass of a
//! held call parses no argument twice.
//!
//! # How many times the authorizer runs
//!
//! In a compiled set every rule is a permit with its own scope and
//! conditions, so Cedar's answer names every rule that was satisfied,
//! forbids and approval rules included, and every rule that failed. Each is
//! filed back under the stage of its bundle and kind, which gives the same
//! stages, and the same decision, as evaluating the floor's forbids and each
//! team's forbids and permits on their own. The floor is in the first team's
//! set only, so each floor rule is evaluated once per pass. One pass runs
//! Cedar once for each team that applies, and the pass that assumes the
//! approvals runs only when the first pass found a hold:
//!
//! | Decision | Calls inside one namespace | Calls across two namespaces |
//! |---|---|---|
//! | Denied before policy (foreign trust domain, no namespace, request or context refused, no bundle) | 0 | 0 |
//! | Allow | 1 | 2 |
//! | Deny by a forbid, for want of a permit, by an evaluation error or an unexpected response, or for a hold nobody may approve | 1 | 2 |
//! | Hold, or deny because the approval would not lift the hold | 2 | 4 |
//!
//! Before the compiled sets a pass ran Cedar once for the floor and twice for
//! each team, with a new authorizer each time: three calls inside one
//! namespace and five across two, in every pass, so six and ten for a hold.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cedar_policy::{
    AuthorizationError, Authorizer, Decision as CedarDecision, Effect as CedarEffect,
    EvaluationError, Policy, PolicyId, PolicySet, Response,
};
#[cfg(test)]
use cedar_policy::{Entities, Request};
use tatarus_core::{ActionClass, Effect, Namespace, RuleId, TaintFlags, TaintView, TrustDomain};

use crate::approval::{ApproverCount, Approvers, CodeMode, Hold, HoldSpec};
use crate::bundle::{Bundle, BundleVersion, CATCH_ALL_ID, PlatformFloor, RuleKind, TeamPolicy};
use crate::decision::{
    Decision, Denial, DenialDetail, EvaluationErrorKind, Holds, PassTrace, Permit, RequestFault,
    RuleFailure, StageKind, StageTrace, Trace,
};
use crate::input::{DecisionInput, FixedContext, Prepared, Tool};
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
    /// A rule of a team bundle has the identifier of a rule of the floor, so
    /// the two cannot be evaluated in one policy set. The loader qualifies
    /// every identifier with its owner and refuses a team in the floor's
    /// namespace, so this is a defect in a bundle that did not pass it.
    #[error("a rule of the bundle of namespace `{0}` has the identifier of a floor rule")]
    RuleCollision(Namespace),
    /// A rule of the floor or of the team bundle of this namespace could not
    /// be put into the form the store evaluates. A rule that passed the
    /// loader always can, so this is a defect, and the store is refused
    /// rather than evaluating without the rule.
    #[error("a rule for namespace `{0}` could not be compiled for evaluation")]
    Uncompilable(Namespace),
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
    teams: BTreeMap<Namespace, Team>,
    authorizer: Authorizer,
    /// How many times [`evaluate`] has run the authorizer, for the tests
    /// that pin the number of calls per decision.
    #[cfg(test)]
    runs: std::sync::atomic::AtomicUsize,
}

/// One team's bundle, with the policy sets compiled for it when the store
/// was built.
///
/// In a compiled set every rule is written as a permit with its own scope
/// and conditions, whatever its effect in the bundle. A permit and a forbid
/// of one body are satisfied by the same requests and fail on the same
/// requests, and Cedar names every satisfied permit of an allow, so one run
/// over a compiled set tells which forbids, approval rules and permits were
/// satisfied and which failed. Over the bundle's own sets Cedar names the
/// forbids of a deny and hides the permits, which took one run per stage.
/// The rule's effect is still read from the bundle: [`read_compiled`] files
/// each satisfied rule by the kind the bundle records for it.
struct Team {
    policy: TeamPolicy,
    /// The floor's forbids and approval rules with the team's forbids,
    /// approval rules and permits, for the team that is evaluated first.
    with_floor: PolicySet,
    /// The team's own rules alone, for a team evaluated after another one
    /// in the same pass, which has evaluated the floor already.
    alone: PolicySet,
}

impl PolicyStore {
    /// Builds a store from loaded bundles, for the principals of one trust
    /// domain, and compiles the policy sets that decisions evaluate.
    ///
    /// # Errors
    /// Returns [`StoreError`] when two bundles belong to one namespace, a
    /// team bundle was validated against another schema than the floor, or a
    /// team rule has a floor rule's identifier.
    pub fn new(
        trust_domain: TrustDomain,
        floor: PlatformFloor,
        teams: impl IntoIterator<Item = TeamPolicy>,
    ) -> Result<Self, StoreError> {
        let schema = floor.0.schema().clone();
        // The floor's rules as permits, once, for every team's set. A floor
        // rule that cannot be rewritten is refused under the namespace of the
        // first team, as no team's set can be built without it.
        let floor_rules = as_permits(&floor.0, false);
        let mut by_namespace = BTreeMap::new();
        for team in teams {
            let namespace = team.namespace().clone();
            if !team.bundle.schema().same_as(&schema) {
                return Err(StoreError::SchemaMismatch(namespace));
            }
            let with_floor = compile(&floor_rules, &team.bundle)
                .map_err(|fault| fault.into_error(&namespace))?;
            let alone = compile(&[], &team.bundle).map_err(|fault| fault.into_error(&namespace))?;
            let compiled = Team {
                policy: team,
                with_floor,
                alone,
            };
            if by_namespace.insert(namespace.clone(), compiled).is_some() {
                return Err(StoreError::DuplicateTeam(namespace));
            }
        }
        Ok(Self {
            trust_domain,
            schema,
            floor,
            teams: by_namespace,
            authorizer: Authorizer::new(),
            #[cfg(test)]
            runs: std::sync::atomic::AtomicUsize::new(0),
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
        self.teams.get(namespace).map(|team| team.policy.version())
    }

    /// Who may approve the approval rule `rule` of the floor or of any team
    /// bundle, or `None` when no bundle of the store has an approval rule of
    /// that identifier.
    ///
    /// A caller that holds a verified approval for `rule` and must know
    /// whether the user in `sub` gave it reads it here: an approval for a
    /// rule whose approver is [`Approvers::SelfUser`] is that user's own, and
    /// on a tree whose taint has `untrusted_content` it is not one the
    /// caller may act on (open question C-5).
    #[must_use]
    pub fn hold_approvers(&self, rule: &RuleId) -> Option<&Approvers> {
        self.floor.0.hold_approvers(rule).or_else(|| {
            self.teams
                .values()
                .find_map(|team| team.policy.bundle.hold_approvers(rule))
        })
    }
}

/// Why a compiled set could not be built.
#[derive(Clone, Copy)]
enum CompileFault {
    /// Two rules share an identifier.
    Collision,
    /// A rule could not be rewritten as a permit.
    Rewrite,
}

impl CompileFault {
    fn into_error(self, namespace: &Namespace) -> StoreError {
        match self {
            Self::Collision => StoreError::RuleCollision(namespace.clone()),
            Self::Rewrite => StoreError::Uncompilable(namespace.clone()),
        }
    }
}

/// Every forbid and approval rule of a bundle, and with `permits` every
/// permit, each written as a permit of the same identifier, scope and
/// conditions. The catch-all permit of the bundle's forbid set is left out.
/// A rule that cannot be rewritten gives `Err`, kept in place so the set
/// that would hold it is refused.
///
/// The floor's are taken without its permits: the floor may only forbid, and
/// the loader refuses a floor with a permit, so no floor permit is evaluated.
fn as_permits(bundle: &Bundle, permits: bool) -> Vec<Result<Policy, CompileFault>> {
    let forbids = bundle
        .forbids()
        .policies()
        .filter(|policy| AsRef::<str>::as_ref(policy.id()) != CATCH_ALL_ID);
    let permits = bundle.permits().policies().filter(|_| permits);
    forbids.chain(permits).map(as_permit).collect()
}

/// One rule written as a permit: the same policy with its effect replaced.
///
/// The rewrite goes through Cedar's JSON form of the policy. It is checked by
/// writing the rewritten policy back to that form: with the effect set back,
/// it must be the original, so that nothing but the effect has changed.
fn as_permit(policy: &Policy) -> Result<Policy, CompileFault> {
    if policy.effect() == CedarEffect::Permit {
        return Ok(policy.clone());
    }
    let original = policy.to_json().map_err(|_| CompileFault::Rewrite)?;
    let with_effect = |mut json: serde_json::Value, effect: &str| {
        let slot = json.get_mut("effect").ok_or(CompileFault::Rewrite)?;
        *slot = serde_json::Value::String(effect.to_owned());
        Ok::<_, CompileFault>(json)
    };
    let rewritten = Policy::from_json(
        Some(policy.id().clone()),
        with_effect(original.clone(), "permit")?,
    )
    .map_err(|_| CompileFault::Rewrite)?;
    let back = rewritten.to_json().map_err(|_| CompileFault::Rewrite)?;
    if rewritten.effect() != CedarEffect::Permit || with_effect(back, "forbid")? != original {
        return Err(CompileFault::Rewrite);
    }
    Ok(rewritten)
}

/// Puts the floor's rewritten rules, when given, and every rule of the team
/// bundle, rewritten as a permit, into one policy set.
fn compile(
    floor: &[Result<Policy, CompileFault>],
    team: &Bundle,
) -> Result<PolicySet, CompileFault> {
    let mut set = PolicySet::new();
    for policy in floor.iter().cloned().chain(as_permits(team, true)) {
        set.add(policy?).map_err(|_| CompileFault::Collision)?;
    }
    Ok(set)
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
///    records what it covers and the digest of the canonical form of
///    `input`; see [`Permit::covers`]. A request that has no canonical form
///    is denied.
/// 7. Otherwise every stage is evaluated again as if each holding rule were
///    approved. Unless that gives a clean allow the request is denied now,
///    and nobody is asked for an approval that could not help.
///
/// How many times Cedar runs for each kind of decision is in the module
/// documentation.
///
/// A rule that holds the call for approval by `sub` itself (`@approvers
/// ("self")`) while `sub` is not a user is a deny with the reason
/// `policy_error`: nobody could resolve that ticket.
///
/// The same rule is a deny with the reason `policy_error` and the cause
/// [`DenialDetail::SelfApprovalUnderUntrustedContent`] while the tree's taint has
/// `untrusted_content` set, and an unknown taint record counts as set.
/// Content nobody trusted to instruct the tree may be what asked for the
/// call, and the user it would deceive is the user such a hold would ask, so
/// the user's own approval does not lift a hold raised on a tainted tree: an
/// approval fact for such a rule is not read, and a rule that names no other
/// approver is refused before anyone is asked, naming that rule. A rule that
/// names a group is held for that group as on a clean tree.
#[must_use]
pub fn evaluate(store: &PolicyStore, input: &DecisionInput) -> Decision {
    decide(store, input, RuleTaint::Tree, Passes::Compiled)
}

/// Which taint flags the rules read in `context.tree`.
///
/// `input.context.tree` is the tree's taint, from the tree's record. It is
/// what the permit records and covers, what the digest of the input holds,
/// and what decides whether the user in `sub` may approve (open question
/// C-5). A caller that has shown, value by value, that a call carries no
/// untrusted content may ask for the rules alone to read `untrusted_content`
/// cleared; nothing else reads the cleared view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RuleTaint {
    /// The rules read the tree's effective taint. This is what [`evaluate`]
    /// does.
    #[default]
    Tree,
    /// The rules read `untrusted_content` as cleared and `sensitive_data` as
    /// the tree has it. For a tree whose taint record cannot be read
    /// ([`TaintView::Unknown`]) this is [`RuleTaint::Tree`]: the rules read it
    /// as fully tainted, because nothing is known that could be relaxed.
    UntrustedContentCleared,
}

impl RuleTaint {
    /// The flags the rules read for a tree whose taint view is `tree`.
    #[must_use]
    pub const fn flags_for(self, tree: TaintView) -> TaintFlags {
        match (self, tree) {
            (Self::UntrustedContentCleared, TaintView::Known(flags)) => TaintFlags {
                untrusted_content: false,
                sensitive_data: flags.sensitive_data,
            },
            (Self::Tree, _) | (Self::UntrustedContentCleared, TaintView::Unknown) => {
                tree.effective()
            }
        }
    }
}

/// Decides one request as [`evaluate`] does, with the rules reading the
/// taint `rule_taint` gives instead of the tree's own.
///
/// Only the `context.tree` attribute the Cedar rules read changes. The check
/// that refuses a hold whose approver is the user in `sub` on a tree with
/// untrusted content, and the dropping of that user's approval facts, read
/// `input.context.tree` as [`evaluate`] does, so clearing the flag for the
/// rules never makes the user the approver of a call on such a tree. A
/// [`Permit`] records and covers `input.context.tree`, not the cleared view.
#[must_use]
pub fn evaluate_with_rule_taint(
    store: &PolicyStore,
    input: &DecisionInput,
    rule_taint: RuleTaint,
) -> Decision {
    decide(store, input, rule_taint, Passes::Compiled)
}

/// The same decision, reached by running Cedar once for every stage of every
/// pass, as the evaluator did before the compiled sets. It is the oracle the
/// equivalence test compares [`evaluate`] with.
#[cfg(test)]
pub(crate) fn evaluate_by_stages(store: &PolicyStore, input: &DecisionInput) -> Decision {
    decide(store, input, RuleTaint::Tree, Passes::ByStage)
}

/// How a pass runs Cedar.
#[derive(Clone, Copy)]
enum Passes {
    /// Once per applicable team, over the compiled set.
    Compiled,
    /// Once per stage: the floor, then each team's forbids and permits.
    #[cfg(test)]
    ByStage,
}

fn decide(
    store: &PolicyStore,
    input: &DecisionInput,
    rule_taint: RuleTaint,
    passes: Passes,
) -> Decision {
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
                trace.team_versions.push((namespace, team.policy.version()));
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

    // The context is translated once, here, where the first pass used to
    // translate it: a context that Cedar cannot read is denied after the
    // teams are known, as before, and the second pass reads the same
    // translation.
    let fixed = match prepared.fixed_context(rule_taint.flags_for(input.context.tree)) {
        Ok(fixed) => fixed,
        Err(detail) => return deny(detail, None, trace),
    };

    let call = Call {
        store,
        teams: &teams,
        prepared: &prepared,
        fixed: &fixed,
        passes,
        tool: &input.resource,
        sub_is_user: input.context.sub.as_user().is_some(),
        // The tree's own taint, whatever `rule_taint` lets the rules read:
        // a call that carries no untrusted value may still have been asked
        // for by the content that tainted the tree, so clearing the flag for
        // the rules never makes the user the approver (C-5). An unknown
        // record is read as fully tainted.
        untrusted_content: input.context.tree.effective().untrusted_content,
    };
    // Only the user in `sub` can approve under `@approvers("self")`, and only
    // for a tree that holds no untrusted content, so an approval fact for
    // such a rule does not count for any other subject or on a tainted tree.
    // Dropping it, instead of acting on it, keeps the hold in force and the
    // call a deny: adding an approval to a request never turns a deny into a
    // hold or an allow. The ticket for such a hold could not be resolved in
    // the first place, so a fact like this is not one a verified assertion
    // produced.
    let mut approved = input.context.approved_rules.as_set().clone();
    if !call.sub_is_user || call.untrusted_content {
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
    // property proved about another piece of code. It runs only here, for a
    // call that a rule holds.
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
    Decision::Allow(Permit::new(input, input_digest, rules, trace))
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

impl StageResult {
    /// A stage of this kind over this bundle in which nothing has been found
    /// yet.
    fn empty(kind: StageKind, bundle: &Bundle) -> Self {
        Self {
            trace: StageTrace {
                kind,
                owner: bundle.owner().clone(),
                version: bundle.version(),
                satisfied: Vec::new(),
                errored: Vec::new(),
                unexpected_response: false,
            },
            plain_forbids: Vec::new(),
            holds: Vec::new(),
        }
    }

    /// Records that this rule's condition was satisfied, and what the rule
    /// does when it is. A permit filed as a forbid, or the reverse, is a
    /// response this library does not accept.
    fn satisfied(&mut self, rule: &RuleId, kind: &RuleKind) {
        let expected = match (self.trace.kind, kind) {
            (StageKind::FloorForbids | StageKind::TeamForbids, RuleKind::Forbid) => {
                self.plain_forbids.push(rule.clone());
                true
            }
            (StageKind::FloorForbids | StageKind::TeamForbids, RuleKind::Hold(spec)) => {
                self.holds.push((rule.clone(), spec.clone()));
                true
            }
            (StageKind::TeamPermits, RuleKind::Permit) => true,
            (StageKind::FloorForbids | StageKind::TeamForbids, RuleKind::Permit)
            | (StageKind::TeamPermits, RuleKind::Forbid | RuleKind::Hold(_)) => false,
        };
        if expected {
            self.trace.satisfied.push(rule.clone());
        } else {
            self.trace.unexpected_response = true;
        }
    }

    fn sort(&mut self) {
        self.trace.satisfied.sort();
        self.trace.errored.sort_by(|a, b| a.rule.cmp(&b.rule));
        self.plain_forbids.sort();
        self.holds.sort_by(|a, b| a.0.cmp(&b.0));
    }
}

/// One request and the bundles that apply to it.
struct Call<'a> {
    store: &'a PolicyStore,
    teams: &'a [&'a Team],
    prepared: &'a Prepared<'a>,
    fixed: &'a FixedContext,
    passes: Passes,
    tool: &'a Tool,
    /// Whether `sub` is a user, which decides whether a hold whose approver
    /// is `sub` can ever be resolved.
    sub_is_user: bool,
    /// Whether the tree's effective taint has `untrusted_content` set, which
    /// decides whether the user in `sub` may approve at all: the content
    /// that tainted the tree may be what asked for the call.
    untrusted_content: bool,
}

impl Call<'_> {
    /// Whether the rule is an approval rule of the floor or of an applicable
    /// team whose approver is the user in `sub`.
    fn is_self_approval(&self, rule: &RuleId) -> bool {
        self.store.floor.0.is_self_approval(rule)
            || self
                .teams
                .iter()
                .any(|team| team.policy.bundle.is_self_approval(rule))
    }

    /// Evaluates every stage against one set of approvals.
    ///
    /// Every stage is read even after one of them has decided, so the trace
    /// shows everything that applies to the request. The cost is bounded by
    /// the size of at most three bundles, and Cedar runs once per applicable
    /// team.
    fn pass(&self, approved: &BTreeSet<RuleId>) -> Result<(PassTrace, Verdict), DenialDetail> {
        let request = self
            .prepared
            .request_with(&self.store.schema, self.fixed, approved)?;
        let entities = self.prepared.entities();

        let mut stages = Vec::with_capacity(self.teams.len().saturating_mul(2).saturating_add(1));
        let mut without_permit = None;
        match self.passes {
            Passes::Compiled => {
                for (index, team) in self.teams.iter().enumerate() {
                    let bundle = &team.policy.bundle;
                    // The floor is in the first team's set and nowhere else,
                    // so one pass evaluates each floor rule once.
                    let (floor, set) = match index {
                        0 => (Some(&self.store.floor.0), &team.with_floor),
                        _ => (None, &team.alone),
                    };
                    let response = self.store.authorizer.is_authorized(&request, set, entities);
                    #[cfg(test)]
                    self.store
                        .runs
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let found = read_compiled(&response, floor, bundle);
                    if found.permits.trace.satisfied.is_empty() {
                        without_permit.get_or_insert_with(|| team.policy.namespace().clone());
                    }
                    stages.extend(found.floor);
                    stages.push(found.forbids);
                    stages.push(found.permits);
                }
            }
            #[cfg(test)]
            Passes::ByStage => {
                let authorizer = &self.store.authorizer;
                stages.push(run_stage(
                    authorizer,
                    StageKind::FloorForbids,
                    &self.store.floor.0,
                    &request,
                    entities,
                ));
                for team in self.teams {
                    let bundle = &team.policy.bundle;
                    stages.push(run_stage(
                        authorizer,
                        StageKind::TeamForbids,
                        bundle,
                        &request,
                        entities,
                    ));
                    let permits = run_stage(
                        authorizer,
                        StageKind::TeamPermits,
                        bundle,
                        &request,
                        entities,
                    );
                    if permits.trace.satisfied.is_empty() {
                        without_permit.get_or_insert_with(|| team.policy.namespace().clone());
                    }
                    stages.push(permits);
                }
            }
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
        // Open question C-5, decided fail closed: the user in `sub` may not
        // approve a call of a tree that holds untrusted content. The content
        // that tainted the tree may be what asked for the call, and the user
        // it would deceive is the user such a hold would ask. A hold on a
        // tainted tree needs an approver the content could not reach, and a
        // rule that names none is refused rather than asked of the user or,
        // worse, let through. The cause names this case, and the deciding
        // rule in the receipt says which rule asked for the user alone.
        if self.untrusted_content
            && let Some(hold) = holds
                .iter()
                .find(|hold| hold.approvers == Approvers::SelfUser)
        {
            return Verdict::Deny(
                DenialDetail::SelfApprovalUnderUntrustedContent,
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

/// What one run of Cedar over a compiled set found, split into the stages
/// the trace shows.
struct Compiled {
    /// The floor's stage, when the set held the floor.
    floor: Option<StageResult>,
    forbids: StageResult,
    permits: StageResult,
}

/// Where a policy of a compiled set comes from.
#[derive(Clone, Copy)]
enum Place {
    Floor,
    Team,
}

/// Whether the bundle holds this rule with the effect its kind says: a
/// forbid or an approval rule in the forbid set as a forbid, a permit in the
/// permit set as a permit. The loader files every rule so; a rule filed
/// otherwise is a response this library does not accept.
fn filed_as_written(bundle: &Bundle, id: &PolicyId, kind: &RuleKind) -> bool {
    let (set, effect) = match kind {
        RuleKind::Permit => (bundle.permits(), CedarEffect::Permit),
        RuleKind::Forbid | RuleKind::Hold(_) => (bundle.forbids(), CedarEffect::Forbid),
    };
    set.policy(id)
        .is_some_and(|policy| policy.effect() == effect)
}

/// Reads Cedar's answer over a compiled set, in which every rule is a
/// permit, and checks that it has one of the two shapes expected: allow,
/// decided by a non-empty set of rules of the floor or the team, or deny,
/// decided by nothing, when no rule was satisfied. Each satisfied or failing
/// rule is filed under the stage of its bundle and kind, which gives the
/// stages the stage-by-stage evaluation gave. Any other answer, a rule the
/// bundles do not hold, or a rule whose effect in its bundle is not the one
/// its kind says, marks a stage as unexpected, which denies the request.
fn read_compiled(response: &Response, floor: Option<&Bundle>, team: &Bundle) -> Compiled {
    let mut found = Compiled {
        floor: floor.map(|bundle| StageResult::empty(StageKind::FloorForbids, bundle)),
        forbids: StageResult::empty(StageKind::TeamForbids, team),
        permits: StageResult::empty(StageKind::TeamPermits, team),
    };

    let resolve = |id: &PolicyId| {
        floor
            .and_then(|bundle| bundle.rule(id).map(|rule| (Place::Floor, bundle, rule)))
            .or_else(|| team.rule(id).map(|rule| (Place::Team, team, rule)))
    };
    // The stage a rule of this place and kind is filed under. A floor rule
    // is filed under the floor's stage whatever its kind, where a permit is
    // unexpected; `None` for a floor rule when the set has no floor.
    fn stage<'s>(
        found: &'s mut Compiled,
        place: Place,
        kind: &RuleKind,
    ) -> Option<&'s mut StageResult> {
        match (place, kind) {
            (Place::Floor, _) => found.floor.as_mut(),
            (Place::Team, RuleKind::Permit) => Some(&mut found.permits),
            (Place::Team, RuleKind::Forbid | RuleKind::Hold(_)) => Some(&mut found.forbids),
        }
    }

    let diagnostics = response.diagnostics();
    for error in diagnostics.errors() {
        match error {
            AuthorizationError::PolicyEvaluationError(error) => {
                match resolve(error.policy_id()).and_then(|(place, _, (rule, kind))| {
                    stage(&mut found, place, kind).map(|stage| (stage, rule))
                }) {
                    Some((stage, rule)) => stage.trace.errored.push(RuleFailure {
                        rule: rule.clone(),
                        kind: error_kind(error.inner()),
                    }),
                    None => found.forbids.trace.unexpected_response = true,
                }
            }
        }
    }

    let deciding: Vec<&PolicyId> = diagnostics.reason().collect();
    match response.decision() {
        // A set of permits allows exactly when one of them is satisfied, and
        // then names it.
        CedarDecision::Allow if deciding.is_empty() => {
            found.permits.trace.unexpected_response = true;
        }
        CedarDecision::Allow => {}
        CedarDecision::Deny if deciding.is_empty() => {}
        CedarDecision::Deny => found.forbids.trace.unexpected_response = true,
    }
    for id in deciding {
        match resolve(id) {
            Some((place, bundle, (rule, kind))) => {
                let sound = filed_as_written(bundle, id, kind);
                match stage(&mut found, place, kind) {
                    Some(stage) if sound => stage.satisfied(rule, kind),
                    Some(stage) => stage.trace.unexpected_response = true,
                    None => found.forbids.trace.unexpected_response = true,
                }
            }
            None => found.forbids.trace.unexpected_response = true,
        }
    }

    if let Some(stage) = found.floor.as_mut() {
        stage.sort();
    }
    found.forbids.sort();
    found.permits.sort();
    found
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
///
/// This is how [`evaluate`] ran every stage before the compiled sets; it is
/// kept as the oracle the equivalence tests compare with.
#[cfg(test)]
fn run_stage(
    authorizer: &Authorizer,
    kind: StageKind,
    bundle: &Bundle,
    request: &Request,
    entities: &Entities,
) -> StageResult {
    let policies = match kind {
        StageKind::FloorForbids | StageKind::TeamForbids => bundle.forbids(),
        StageKind::TeamPermits => bundle.permits(),
    };
    let response = authorizer.is_authorized(request, policies, entities);
    let diagnostics = response.diagnostics();

    let mut stage = StageResult::empty(kind, bundle);
    for error in diagnostics.errors() {
        match error {
            AuthorizationError::PolicyEvaluationError(error) => {
                match bundle.rule(error.policy_id()) {
                    Some((rule, _)) => stage.trace.errored.push(RuleFailure {
                        rule: rule.clone(),
                        kind: error_kind(error.inner()),
                    }),
                    None => stage.trace.unexpected_response = true,
                }
            }
        }
    }

    let deciding: Vec<&PolicyId> = diagnostics.reason().collect();
    match (kind, response.decision()) {
        (StageKind::FloorForbids | StageKind::TeamForbids, CedarDecision::Allow) => {
            let by_catch_all_alone = match deciding.as_slice() {
                [only] => AsRef::<str>::as_ref(*only) == CATCH_ALL_ID,
                [] | [_, _, ..] => false,
            };
            if !by_catch_all_alone {
                stage.trace.unexpected_response = true;
            }
        }
        (StageKind::FloorForbids | StageKind::TeamForbids, CedarDecision::Deny)
        | (StageKind::TeamPermits, CedarDecision::Allow) => {
            if deciding.is_empty() {
                stage.trace.unexpected_response = true;
            }
            for id in deciding {
                match bundle.rule(id) {
                    Some((rule, rule_kind)) => stage.satisfied(rule, rule_kind),
                    None => stage.trace.unexpected_response = true,
                }
            }
        }
        (StageKind::TeamPermits, CedarDecision::Deny) => {
            if !deciding.is_empty() {
                stage.trace.unexpected_response = true;
            }
        }
    }
    stage.sort();
    stage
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

    // ---- The compiled sets decide as the stage-by-stage evaluation did -----

    /// A floor and two teams with every kind of rule that the compiled
    /// evaluation has to file under the right stage: forbids and holds of
    /// the floor, holds for the user and for a group, a forbid that errs for
    /// some requests only, permits of one team for another team's agents.
    /// Built unchecked, so that the erring rule is in it.
    fn equivalence_store() -> PolicyStore {
        let schema = schema();
        let group_hold = RuleKind::Hold(HoldSpec {
            approvers: Approvers::Group {
                group: tatarus_core::GroupName::parse("finance-leads").unwrap(),
                rota: tatarus_core::GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::One,
            code_mode: CodeMode::Compare,
        });
        let floor = PlatformFloor::unchecked(
            &schema,
            &[
                (
                    "no-code-on-untrusted-content",
                    RuleKind::Forbid,
                    r#"forbid (principal, action, resource)
                    when { resource.classes.contains("code_execution") && context.tree.untrusted_content };"#,
                ),
                (
                    "sensitive-needs-user",
                    hold(),
                    r#"forbid (principal, action, resource)
                    when { context.tree.sensitive_data && resource.effect != "read_only" }
                    unless { context.approved_rules.contains("platform::sensitive-needs-user") };"#,
                ),
                (
                    "errs-at-seven-hops",
                    RuleKind::Forbid,
                    r#"forbid (principal, action, resource)
                    when { context.hops_left == 7 && context.sub < 3 };"#,
                ),
            ],
        );
        let finance = TeamPolicy::unchecked(
            "finance",
            &schema,
            &[
                (
                    "allow-reads",
                    RuleKind::Permit,
                    r#"permit (principal, action, resource)
                    when { resource.namespace == principal.namespace && resource.effect == "read_only" };"#,
                ),
                (
                    "allow-ticket-reads",
                    RuleKind::Permit,
                    r#"permit (principal, action, resource)
                    when { resource.backend == "tickets" && resource.effect == "read_only" };"#,
                ),
                (
                    "allow-refunds",
                    RuleKind::Permit,
                    r#"permit (principal, action, resource)
                    when { resource.backend == "erp" && resource.name == "issue_refund" };"#,
                ),
                (
                    "allow-closing",
                    RuleKind::Permit,
                    r#"permit (principal, action, resource)
                    when { resource.backend == "erp" && resource.name == "close_books" };"#,
                ),
                (
                    "refund-limit",
                    RuleKind::Forbid,
                    r#"forbid (principal, action, resource == Tatarus::Tool::"erp/issue_refund")
                    when { if context.input has amount_usd
                           then context.input.amount_usd.greaterThan(decimal("10000.0000"))
                           else true };"#,
                ),
                (
                    "refunds-over-500",
                    group_hold,
                    r#"forbid (principal, action, resource == Tatarus::Tool::"erp/issue_refund")
                    when { if context.input has amount_usd
                           then context.input.amount_usd.greaterThan(decimal("500.0000"))
                           else true }
                    unless { context.approved_rules.contains("finance::refunds-over-500") };"#,
                ),
                (
                    "closing-needs-user",
                    hold(),
                    r#"forbid (principal, action, resource == Tatarus::Tool::"erp/close_books")
                    unless { context.approved_rules.contains("finance::closing-needs-user") };"#,
                ),
                (
                    "no-zone-3-amounts",
                    RuleKind::Forbid,
                    r#"forbid (principal, action, resource)
                    when { context.arg_zones has amount_usd && context.arg_zones.amount_usd == 3 };"#,
                ),
            ],
        );
        let support = TeamPolicy::unchecked(
            "support",
            &schema,
            &[(
                "finance-may-read-tickets",
                RuleKind::Permit,
                r#"permit (principal, action, resource)
                when { principal.namespace == "finance" && resource.backend == "tickets"
                       && resource.effect == "read_only" };"#,
            )],
        );
        PolicyStore::new(
            TrustDomain::parse("prod.example").unwrap(),
            floor,
            [finance, support],
        )
        .unwrap()
    }

    /// Every combination of the facts that steer the rules above: clean
    /// allows, each kind of deny, holds for the user and for a group, holds
    /// lifted by approvals, calls across two teams, requests the schema
    /// refuses, requests Cedar cannot read, and requests without a canonical
    /// form.
    fn equivalence_inputs() -> Vec<DecisionInput> {
        let principals = [
            "spiffe://prod.example/ns/finance/sa/refund-bot",
            "spiffe://prod.example/ns/support/sa/desk-bot",
            "spiffe://prod.example/ns/ops/sa/nobody",
            "spiffe://other.example/ns/finance/sa/refund-bot",
        ];
        let tools: [(&str, &str, &str, Effect, &[ActionClass]); 5] = [
            (
                "finance",
                "ledger",
                "get_entry",
                Effect::ReadOnly,
                &[ActionClass::InternalRecord],
            ),
            (
                "finance",
                "erp",
                "issue_refund",
                Effect::Additive,
                &[ActionClass::FinancialTransaction],
            ),
            (
                "finance",
                "erp",
                "close_books",
                Effect::Destructive,
                &[ActionClass::InternalRecord],
            ),
            (
                "support",
                "tickets",
                "get_ticket",
                Effect::ReadOnly,
                &[ActionClass::CodeExecution],
            ),
            ("finance", "crm", "update_contact", Effect::Additive, &[]),
        ];
        let decimal = |text: &str| json!({ "__extn": { "fn": "decimal", "arg": text } });
        let amounts: [Option<(serde_json::Value, serde_json::Value)>; 8] = [
            None,
            Some((decimal("120.0000"), json!(2))),
            Some((decimal("600.0000"), json!(2))),
            Some((decimal("600.0000"), json!(3))),
            Some((decimal("20000.0000"), json!(1))),
            Some((json!("600.0000"), json!(2))),
            Some((json!(null), json!(2))),
            Some((json!(1.5), json!(2))),
        ];
        let taints = [
            TaintView::Known(TaintFlags::CLEAN),
            TaintView::Known(TaintFlags {
                untrusted_content: false,
                sensitive_data: true,
            }),
            TaintView::Known(TaintFlags {
                untrusted_content: true,
                sensitive_data: false,
            }),
            TaintView::Unknown,
        ];
        let subjects = [
            "usr_3f9a1c2b7d4e5f60",
            "spiffe://prod.example/ns/finance/sa/scheduler",
        ];
        let approvals: [&[&str]; 4] = [
            &[],
            &["finance::refunds-over-500"],
            &[
                "finance::closing-needs-user",
                "platform::sensitive-needs-user",
            ],
            &[
                "finance::refunds-over-500",
                "finance::closing-needs-user",
                "platform::sensitive-needs-user",
            ],
        ];
        let hops = [2, 7];

        let mut inputs = Vec::new();
        for principal in principals {
            for (namespace, backend, name, effect, classes) in tools {
                for amount in &amounts {
                    for taint in taints {
                        for subject in subjects {
                            for approved in approvals {
                                for hops_left in hops {
                                    let mut call = input();
                                    call.principal.id = SpiffeId::parse(principal).unwrap();
                                    call.resource = Tool {
                                        namespace: Namespace::parse(namespace).unwrap(),
                                        backend: BackendName::parse(backend).unwrap(),
                                        name: ToolName::parse(name).unwrap(),
                                        classes: ActionClasses::from_recorded(Some(classes)),
                                        effect,
                                        server_trust_tier: TrustTier::new(1).unwrap(),
                                        agentic: false,
                                    };
                                    if let Some((value, zone)) = amount {
                                        call.context.input = json!({ "amount_usd": value });
                                        call.context.arg_zones = json!({ "amount_usd": zone });
                                    }
                                    call.context.tree = taint;
                                    call.context.sub = Subject::parse(subject).unwrap();
                                    call.context.approved_rules =
                                        VerifiedApprovals::from_verified_assertions(
                                            approved.iter().map(|id| rule(id)),
                                        );
                                    call.context.hops_left = hops_left;
                                    inputs.push(call);
                                }
                            }
                        }
                    }
                }
            }
        }
        inputs
    }

    #[test]
    fn the_compiled_sets_decide_every_request_as_the_stage_by_stage_evaluation_does() {
        let store = equivalence_store();
        let inputs = equivalence_inputs();
        let mut kinds = BTreeMap::new();
        for input in &inputs {
            let compiled = evaluate(&store, input);
            let by_stages = evaluate_by_stages(&store, input);
            assert_eq!(compiled, by_stages, "{input:?}");
            let kind = match &compiled {
                Decision::Allow(_) => "allow".to_owned(),
                Decision::RequireApproval(holds) => format!("hold x{}", holds.count()),
                Decision::Deny(denial) => format!("deny {:?}", denial.detail()),
            };
            *kinds.entry(kind).or_insert(0usize) += 1;
        }
        // The grid reaches every kind of decision, so the equality above is
        // not one between two denies for a reason that comes before policy.
        for expected in [
            "allow",
            "hold x1",
            "hold x2",
            "deny Forbidden",
            "deny ForeignTrustDomain",
            "deny SelfApprovalWithoutUser",
            "deny SelfApprovalUnderUntrustedContent",
            "deny EvaluationError(TypeError)",
            "deny RequestInvalid(Schema)",
            "deny RequestInvalid(Context)",
        ] {
            assert!(
                kinds.contains_key(expected),
                "{expected} not reached: {kinds:?}"
            );
        }
        assert!(
            kinds.keys().any(|kind| kind.starts_with("deny NoPermit")),
            "{kinds:?}"
        );
        assert!(
            kinds.keys().any(|kind| kind.starts_with("deny NoBundle")),
            "{kinds:?}"
        );
    }

    #[test]
    fn the_authorizer_runs_once_per_applicable_team_and_pass_and_the_second_pass_only_for_a_hold() {
        use std::sync::atomic::Ordering;
        let store = equivalence_store();
        // (decision kind, teams) -> calls, as the module documentation states.
        let mut seen: BTreeMap<(&str, usize), BTreeSet<usize>> = BTreeMap::new();
        for input in equivalence_inputs() {
            let before = store.runs.load(Ordering::Relaxed);
            let decision = evaluate(&store, &input);
            let runs = store.runs.load(Ordering::Relaxed) - before;
            let trace = explain(&decision);
            let teams = trace.team_versions.len();
            let passes = trace.passes.len();
            // Every pass that ran called Cedar once per team, and no other
            // call was made.
            assert_eq!(runs, teams * passes, "{input:?}");
            let kind = match &decision {
                Decision::Allow(_) => "allow",
                Decision::RequireApproval(_) => "hold",
                Decision::Deny(denial) if passes == 0 => {
                    assert_eq!(runs, 0, "{:?}", denial.detail());
                    "denied before policy"
                }
                Decision::Deny(denial)
                    if denial.detail() == &DenialDetail::ApprovalDoesNotLiftHold =>
                {
                    "hold not lifted"
                }
                Decision::Deny(_) => "deny",
            };
            seen.entry((kind, teams)).or_default().insert(runs);
        }
        let expected: BTreeMap<(&str, usize), BTreeSet<usize>> = [
            (("allow", 1), 1),
            (("allow", 2), 2),
            (("deny", 1), 1),
            (("deny", 2), 2),
            (("hold", 1), 2),
        ]
        .into_iter()
        .map(|(key, runs)| (key, BTreeSet::from([runs])))
        .collect();
        for (key, runs) in &expected {
            assert_eq!(seen.get(key), Some(runs), "{key:?}: {seen:?}");
        }
        for (key, runs) in &seen {
            match key.0 {
                "denied before policy" => assert_eq!(runs, &BTreeSet::from([0])),
                "hold not lifted" => assert_eq!(runs, &BTreeSet::from([2 * key.1])),
                // A hold across two namespaces is not in the grid; it runs
                // both passes for both teams.
                "hold" => assert_eq!(runs, &BTreeSet::from([2 * key.1])),
                _ => assert_eq!(expected.get(key), Some(runs), "{key:?}"),
            }
        }
        assert!(seen.keys().any(|key| key.0 == "denied before policy"));
    }

    #[test]
    fn the_compiled_sets_refuse_a_misfiled_rule_as_the_stage_by_stage_evaluation_does() {
        // A permit filed as a forbid, or a forbid filed as a permit, is a
        // bundle the loader never produces. Both evaluations deny it as an
        // unexpected response when the misfiled rule is satisfied. The
        // compiled evaluation sees every satisfied rule, so it is the
        // stricter of the two: a misfiled permit satisfied beside a real
        // forbid is unexpected there, where the stage-by-stage evaluation
        // saw only the forbid, which Cedar names alone, and denied it as
        // forbidden. The traces can differ in which stages carry the flag.
        // The decision is what the caller acts on: a deny either way.
        let forbid = "forbid (principal, action, resource);";
        for (floor, team) in [
            (
                vec![],
                vec![
                    ("allow", RuleKind::Permit, PERMIT),
                    ("misfiled", RuleKind::Forbid, PERMIT),
                ],
            ),
            (
                vec![],
                vec![
                    ("allow", RuleKind::Permit, PERMIT),
                    ("misfiled", RuleKind::Permit, forbid),
                ],
            ),
            (
                vec![],
                vec![
                    ("allow", RuleKind::Permit, PERMIT),
                    ("hold", hold(), HOLD),
                    ("misfiled", RuleKind::Permit, forbid),
                ],
            ),
            (
                vec![("misfiled", RuleKind::Forbid, PERMIT)],
                vec![("allow", RuleKind::Permit, PERMIT)],
            ),
            (
                vec![("misfiled", RuleKind::Forbid, PERMIT)],
                vec![
                    ("allow", RuleKind::Permit, PERMIT),
                    ("misfiled", RuleKind::Permit, forbid),
                ],
            ),
        ] {
            let store = store(&floor, &team);
            let compiled = denial(&evaluate(&store, &input())).clone();
            let by_stages = denial(&evaluate_by_stages(&store, &input())).clone();
            assert_eq!(compiled.detail(), &DenialDetail::UnexpectedEngineResponse);
            assert_eq!(compiled.detail(), by_stages.detail());
            assert_eq!(compiled.deciding_rule(), by_stages.deciding_rule());
        }
    }

    #[test]
    fn the_compiled_sets_report_an_erring_rule_as_the_stage_by_stage_evaluation_does() {
        let store = store(
            &[(
                "broken-floor",
                RuleKind::Forbid,
                "forbid (principal, action, resource) when { context.hops_left == 7 && context.sub < 3 };",
            )],
            &[
                ("allow", RuleKind::Permit, PERMIT),
                ("hold", hold(), HOLD),
                (
                    "broken",
                    RuleKind::Forbid,
                    "forbid (principal, action, resource) when { context.sub < 3 };",
                ),
                (
                    "broken-permit",
                    RuleKind::Permit,
                    "permit (principal, action, resource) when { context.hops_left == 7 && context.sub < 3 };",
                ),
            ],
        );
        for hops_left in [2, 7] {
            let mut call = input();
            call.context.hops_left = hops_left;
            let decision = evaluate(&store, &call);
            assert_eq!(decision, evaluate_by_stages(&store, &call));
            assert!(matches!(
                denial(&decision).detail(),
                DenialDetail::EvaluationError(EvaluationErrorKind::TypeError)
            ));
        }
    }

    #[test]
    fn a_team_rule_with_a_floor_rules_identifier_cannot_form_a_store() {
        // The loader refuses a team in the floor's namespace, so this needs
        // the unchecked constructor. The compiled set would have two policies
        // of one identifier, and the store refuses to be built.
        let schema = schema();
        let floor = PlatformFloor::unchecked(
            &schema,
            &[(
                "same",
                RuleKind::Forbid,
                "forbid (principal, action, resource);",
            )],
        );
        let team =
            TeamPolicy::unchecked("platform", &schema, &[("same", RuleKind::Permit, PERMIT)]);
        assert!(matches!(
            PolicyStore::new(TrustDomain::parse("prod.example").unwrap(), floor, [team]),
            Err(StoreError::RuleCollision(_))
        ));
    }

    /// A store of the `typical` size of the latency test: a floor of 24
    /// rules and two teams of 48, with the rules the requests below need.
    fn timing_store() -> PolicyStore {
        let schema = schema();
        let mut floor: Vec<(String, RuleKind, String)> = vec![(
            "no-code-on-untrusted-content".to_owned(),
            RuleKind::Forbid,
            r#"forbid (principal, action, resource)
            when { resource.classes.contains("code_execution") && context.tree.untrusted_content };"#
                .to_owned(),
        )];
        for index in 1..24 {
            floor.push((
                format!("floor-{index}"),
                RuleKind::Forbid,
                format!(
                    r#"forbid (principal, action, resource)
                    when {{ resource.classes.contains("external_sink") && context.tree.sensitive_data
                           && resource.server_trust_tier > {} && context.hops_left < 1 }};"#,
                    index % 3
                ),
            ));
        }
        let group_hold = RuleKind::Hold(HoldSpec {
            approvers: Approvers::Group {
                group: tatarus_core::GroupName::parse("finance-leads").unwrap(),
                rota: tatarus_core::GroupName::parse("finance-oncall").unwrap(),
            },
            approver_count: ApproverCount::One,
            code_mode: CodeMode::Compare,
        });
        let filler = |rules: &mut Vec<(String, RuleKind, String)>, from: usize| {
            for index in from..48 {
                rules.push(match index % 3 {
                    0 => (
                        format!("filler-{index}"),
                        RuleKind::Forbid,
                        format!(
                            r#"forbid (principal, action, resource == Tatarus::Tool::"svc{index}/op{index}")
                            when {{ context.tree.sensitive_data }};"#
                        ),
                    ),
                    1 => (
                        format!("filler-{index}"),
                        RuleKind::Forbid,
                        r#"forbid (principal, action, resource)
                        when { resource.classes.contains("external_sink") && context.tree.sensitive_data
                               && principal.trust_tier > 2 };"#
                            .to_owned(),
                    ),
                    _ => (
                        format!("filler-{index}"),
                        RuleKind::Permit,
                        format!(
                            r#"permit (principal, action, resource)
                            when {{ resource.backend == "svc{index}" && resource.effect == "read_only" }};"#
                        ),
                    ),
                });
            }
        };
        let mut finance: Vec<(String, RuleKind, String)> = vec![
            (
                "allow-reads".to_owned(),
                RuleKind::Permit,
                r#"permit (principal, action, resource)
                when { resource.namespace == principal.namespace && resource.effect == "read_only" };"#
                    .to_owned(),
            ),
            (
                "allow-ticket-reads".to_owned(),
                RuleKind::Permit,
                r#"permit (principal, action, resource)
                when { resource.backend == "tickets" && resource.effect == "read_only" };"#
                    .to_owned(),
            ),
            (
                "allow-refunds".to_owned(),
                RuleKind::Permit,
                r#"permit (principal, action, resource)
                when { resource.backend == "erp" && resource.name == "issue_refund" };"#
                    .to_owned(),
            ),
            (
                "refund-limit".to_owned(),
                RuleKind::Forbid,
                r#"forbid (principal, action, resource == Tatarus::Tool::"erp/issue_refund")
                when { if context.input has amount_usd
                       then context.input.amount_usd.greaterThan(decimal("10000.0000")) else true };"#
                    .to_owned(),
            ),
            (
                "refunds-over-500".to_owned(),
                group_hold,
                r#"forbid (principal, action, resource == Tatarus::Tool::"erp/issue_refund")
                when { if context.input has amount_usd
                       then context.input.amount_usd.greaterThan(decimal("500.0000")) else true }
                unless { context.approved_rules.contains("finance::refunds-over-500") };"#
                    .to_owned(),
            ),
        ];
        filler(&mut finance, 5);
        let mut support: Vec<(String, RuleKind, String)> = vec![(
            "finance-may-read-tickets".to_owned(),
            RuleKind::Permit,
            r#"permit (principal, action, resource)
            when { principal.namespace == "finance" && resource.backend == "tickets"
                   && resource.effect == "read_only" };"#
                .to_owned(),
        )];
        filler(&mut support, 1);
        fn as_refs(rules: &[(String, RuleKind, String)]) -> Vec<(&str, RuleKind, &str)> {
            rules
                .iter()
                .map(|(id, kind, text)| (id.as_str(), kind.clone(), text.as_str()))
                .collect()
        }
        PolicyStore::new(
            TrustDomain::parse("prod.example").unwrap(),
            PlatformFloor::unchecked(&schema, &as_refs(&floor)),
            [
                TeamPolicy::unchecked("finance", &schema, &as_refs(&finance)),
                TeamPolicy::unchecked("support", &schema, &as_refs(&support)),
            ],
        )
        .unwrap()
    }

    /// Times the compiled evaluation against the stage-by-stage one on the
    /// same requests, interleaved, so that both see the same machine. A
    /// release build on a quiet machine is the only one whose times mean
    /// anything:
    ///
    /// ```text
    /// cargo test --release -p tatarus-policy --lib -- --ignored compiled_against_stage_by_stage --nocapture
    /// ```
    #[test]
    #[ignore = "a timing: run it in a release build on a quiet machine"]
    fn compiled_against_stage_by_stage_timing() {
        use std::hint::black_box;
        use std::time::Instant;
        let store = timing_store();
        let read = input();
        let refund = |amount: &str| {
            let mut call = input();
            call.resource.backend = BackendName::parse("erp").unwrap();
            call.resource.name = ToolName::parse("issue_refund").unwrap();
            call.resource.classes =
                ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction]));
            call.resource.effect = Effect::Additive;
            call.context.input =
                json!({ "amount_usd": { "__extn": { "fn": "decimal", "arg": amount } } });
            call.context.arg_zones = json!({ "amount_usd": 2 });
            call
        };
        let mut read_only = read.clone();
        read_only.resource.effect = Effect::ReadOnly;
        let mut other_team = read_only.clone();
        other_team.resource.namespace = Namespace::parse("support").unwrap();
        other_team.resource.backend = BackendName::parse("tickets").unwrap();
        other_team.resource.name = ToolName::parse("get_ticket").unwrap();
        let mut no_permit = read.clone();
        no_permit.resource.backend = BackendName::parse("crm").unwrap();
        let requests = [
            ("read, allowed", read_only),
            ("refund with a typed amount, allowed", refund("120.0000")),
            ("refund held for approval", refund("600.0000")),
            ("refund over the team's limit, denied", refund("20000.0000")),
            ("no permit matches, denied", no_permit),
            (
                "read of another team's tool, allowed by both teams",
                other_team,
            ),
        ];
        let iterations: usize = 20_000;
        let percentile = |sorted: &[std::time::Duration], per_mille: usize| {
            sorted[(sorted.len() - 1) * per_mille / 1000].as_secs_f64() * 1e6
        };
        println!(
            "{:<52} {:>9} {:>9} {:>9} {:>9}",
            "typical bundle (24 floor, 48 per team)", "old p50", "new p50", "old p99", "new p99"
        );
        for (name, call) in &requests {
            let mut old = Vec::with_capacity(iterations);
            let mut new = Vec::with_capacity(iterations);
            for _ in 0..iterations / 10 {
                black_box(evaluate(&store, call));
                black_box(evaluate_by_stages(&store, call));
            }
            for _ in 0..iterations {
                let start = Instant::now();
                let a = evaluate_by_stages(black_box(&store), black_box(call));
                old.push(start.elapsed());
                let start = Instant::now();
                let b = evaluate(black_box(&store), black_box(call));
                new.push(start.elapsed());
                assert_eq!(a, b);
            }
            old.sort_unstable();
            new.sort_unstable();
            println!(
                "{name:<52} {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
                percentile(&old, 500),
                percentile(&new, 500),
                percentile(&old, 990),
                percentile(&new, 990)
            );
        }
    }
}
