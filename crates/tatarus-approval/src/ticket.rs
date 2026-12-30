//! Single-use approval ticket state machine, separation of duties, rota checks,
//! and protocol pause signals (`ADR 0012`, `APR-017`, `APR-034..060`, `APR-085..100`, `APR-115..116`).

pub mod verifier;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{
    ActionClasses, Effect, GroupName, JSONRPC_REFUSAL, JSONRPC_URL_ELICITATION_REQUIRED, KeyId,
    Namespace, OperationId, PersonId, Reason, RuleId, Sha256Digest, SpiffeId, Subject, TicketId,
    Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::constant_time_eq;
use tatarus_crypto::random::random_array;
use tatarus_policy::{ApproverCount, Approvers, CodeMode, Hold, VerifiedApprovals};
use tatarus_registry::{CredentialId, Registry};
use tatarus_wal::statement::{ApprovalUse, Approver as WalApprover, Approvers as WalApprovers};

use crate::ApprovalError;
use crate::code::{
    DEFAULT_CROSS_MIDNIGHT_GRACE, EntryCodeKey, duration_since_utc_midnight, effective_code_mode,
    utc_day_for,
};
use crate::digest::{ApprovalSubject, PreviewBinding};
use crate::display::MAX_DISPLAY_ARGUMENTS;
use crate::payment::{PaymentConfirmation, PaymentRoute};
use crate::webauthn::{SignedDecision, VerifiedAssertion, VerifiedDenial, encoded_challenge_for};

/// Default ticket lifetime for a single-approver hold (`15 minutes`, `APR-085`).
pub const SINGLE_APPROVER_TTL: Duration = Duration::from_secs(15 * 60);

/// Default ticket lifetime when any rule requires two approvers (`30 minutes`, `APR-086`).
pub const TWO_APPROVER_TTL: Duration = Duration::from_secs(30 * 60);

/// Maximum ticket lifetime on an asynchronous route (`24 hours`, `APR-087`).
pub const MAX_ASYNC_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum lifetime of a WebAuthn signing challenge (`5 minutes`, `APR-088`).
pub const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);

/// Default wrong entry-code attempts before a ticket is permanently voided (`APR-Q3`).
pub const MAX_WRONG_CODE_ATTEMPTS: u8 = 3;

/// The value callers should give [`TicketSpec::distinct_person_across_rules`]: one person
/// may satisfy at most one holding rule of a ticket (`ADR 0012`, "two approvers are two
/// distinct people"). `TicketSpec` has no `Default`, so every caller sets the field.
pub const DEFAULT_DISTINCT_PERSON_ACROSS_RULES: bool = true;

/// Default minimum human reading duration below which a decision is flagged (`3 seconds`, `APR-118`).
pub const DEFAULT_MIN_READ_DURATION: Duration = Duration::from_secs(3);

/// Default polling interval hinted on group-pending pause signals (`5 seconds`, `APR-057`, `APR-058`).
pub const DEFAULT_POLL_AFTER_MS: u64 = 5_000;

/// Maximum outstanding unused challenges retained on a single ticket.
pub const MAX_CHALLENGES_PER_TICKET: usize = 16;

/// Opaque 256-bit challenge identifier issued when the signing page loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChallengeId([u8; 32]);

impl ChallengeId {
    /// Builds a challenge identifier from 32 random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One holding rule attached to a ticket, convertible from [`tatarus_policy::Hold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldingRule {
    /// Policy rule identifier holding the call.
    pub rule: RuleId,
    /// Who may approve (`SelfUser` or `Group { group, rota }`).
    pub approvers: Approvers,
    /// Distinct people required (`One` or `Two`).
    pub approver_count: ApproverCount,
    /// Requested code mode before platform-floor escalation.
    pub code_mode: CodeMode,
}

impl From<&Hold> for HoldingRule {
    fn from(hold: &Hold) -> Self {
        Self {
            rule: hold.rule().clone(),
            approvers: hold.approvers().clone(),
            approver_count: hold.approver_count(),
            code_mode: hold.code_mode(),
        }
    }
}

impl From<Hold> for HoldingRule {
    fn from(hold: Hold) -> Self {
        Self::from(&hold)
    }
}

/// Dynamic exclusion and live-standing facts consulted at registration, assertion
/// recording, Engine verification, and Token Service mint redemption (`APR-091..097`).
///
/// Agent owners for `subject.actor_chain` and `linked_actor_chains` are resolved
/// directly from `&Registry` so callers cannot omit an accountable owner by mistake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionContext {
    /// `sub` users of transitively linked delegation trees (`APR-092`, `APR-093`).
    pub linked_subjects: BTreeSet<UserHandle>,
    /// Workload `SpiffeId`s from actor chains of transitively linked trees; each
    /// must exist in `&Registry` and its owner is excluded from group approvals.
    pub linked_actor_chains: Vec<SpiffeId>,
    /// Additional excluded `PersonId`s (for example historical owners from the mint log).
    pub extra_excluded_people: BTreeSet<PersonId>,
    /// People revoked or deactivated dynamically via the revocation/IdP feed (`APR-094`, `APR-097`).
    pub live_revoked_people: BTreeSet<PersonId>,
    /// Optional live IdP group-membership snapshot overriding static Registry group lists (`APR-095`).
    pub live_group_members: Option<BTreeMap<GroupName, BTreeSet<PersonId>>>,
}

fn canonical_person_id(person: &PersonId) -> String {
    person.as_str().to_ascii_lowercase()
}

fn set_contains_person_folded<'a>(
    items: impl IntoIterator<Item = &'a PersonId>,
    person: &PersonId,
) -> bool {
    let target = canonical_person_id(person);
    items.into_iter().any(|p| canonical_person_id(p) == target)
}

impl ExclusionContext {
    fn chain_owners(
        &self,
        subject: &ApprovalSubject,
        registry: &Registry,
    ) -> Result<BTreeSet<PersonId>, ApprovalError> {
        let mut owners = self.extra_excluded_people.clone();
        for spiffe_id in subject
            .actor_chain
            .iter()
            .chain(self.linked_actor_chains.iter())
        {
            let Some(agent) = registry.agent_by_spiffe_id(spiffe_id) else {
                return Err(ApprovalError::UnknownActorInChain);
            };
            owners.insert(agent.owner.clone());
        }
        Ok(owners)
    }

    fn is_person_in_group(
        &self,
        person: &PersonId,
        group: &GroupName,
        registry: &Registry,
    ) -> bool {
        if let Some(overrides) = &self.live_group_members {
            return overrides
                .get(group)
                .is_some_and(|members| set_contains_person_folded(members, person));
        }
        registry
            .group_members(group)
            .is_some_and(|members| set_contains_person_folded(members, person))
    }

    fn is_person_revoked(&self, person: &PersonId, registry: &Registry) -> bool {
        if set_contains_person_folded(&self.live_revoked_people, person) {
            return true;
        }
        registry
            .approver_by_person(person)
            .is_none_or(|entry| entry.revoked)
    }

    fn check_person_eligible_for_rule(
        &self,
        person: &PersonId,
        sub: &Subject,
        chain_owners: &BTreeSet<PersonId>,
        rule: &HoldingRule,
        registry: &Registry,
    ) -> Result<(), &'static str> {
        let Some(entry) = registry.approver_by_person(person) else {
            return Err("approver is not registered");
        };
        if entry.revoked || set_contains_person_folded(&self.live_revoked_people, person) {
            return Err("approver has been revoked or deactivated");
        }
        match &rule.approvers {
            Approvers::SelfUser => {
                let Subject::User(sub_user) = sub else {
                    return Err("service subject cannot self-approve");
                };
                if entry.user.as_ref() != Some(sub_user) {
                    return Err("self-approval requires the user in sub");
                }
                Ok(())
            }
            Approvers::Group { group, .. } => {
                if let Subject::User(sub_user) = sub {
                    let Some(user) = &entry.user else {
                        return Err(
                            "group-hold approver for a user-subject call must have an enrolled user handle",
                        );
                    };
                    if user == sub_user {
                        return Err("requesting user in sub cannot approve a group hold");
                    }
                }
                if !self.linked_subjects.is_empty() {
                    let Some(user) = &entry.user else {
                        return Err(
                            "group-hold approver under linked delegation must have an enrolled user handle",
                        );
                    };
                    if self.linked_subjects.contains(user) {
                        return Err("user of a linked delegation tree cannot approve a group hold");
                    }
                }
                if set_contains_person_folded(chain_owners, person) {
                    return Err(
                        "owner of an agent in the actor chain or linked tree cannot approve",
                    );
                }
                if !self.is_person_in_group(person, group, registry) {
                    return Err("approver is not an active member of the required group");
                }
                Ok(())
            }
        }
    }
}

/// Checks that every group [`HoldingRule`] has enough eligible, unrevoked
/// approvers currently on duty in its rota (`APR-115`, `APR-116`).
///
/// An approver excluded from this specific call (the requesting user, an agent
/// owner in the chain or a linked tree, or a revoked/non-member person) does
/// **not** count as on duty for the call.
///
/// With `distinct_person_across_rules` (see [`TicketSpec::distinct_person_across_rules`])
/// the people on duty must also be enough to give every approval of every group rule to
/// a different person: two one-approver rules over a rota with one eligible person on duty
/// are refused here, at registration, rather than left to fail at the second signature.
///
/// # Errors
/// Returns [`ApprovalError::UnknownActorInChain`] if an actor is unregistered,
/// [`ApprovalError::WorkloadCannotSelfApprove`] if `SelfUser` is used with a
/// service `sub`, or [`ApprovalError::ApproverUnavailable`] when an insufficient
/// number of eligible approvers are on duty.
pub fn check_on_duty_availability(
    registry: &Registry,
    holds: &[HoldingRule],
    subject: &ApprovalSubject,
    exclusions: &ExclusionContext,
    distinct_person_across_rules: bool,
    now: UnixMillis,
) -> Result<(), ApprovalError> {
    let chain_owners = exclusions.chain_owners(subject, registry)?;
    // One seat per approval a group hold needs, each with the people who could fill it.
    let mut seats: Vec<Vec<&PersonId>> = Vec::new();
    for hold in holds {
        match &hold.approvers {
            Approvers::SelfUser => {
                if !matches!(subject.sub, Subject::User(_)) {
                    return Err(ApprovalError::WorkloadCannotSelfApprove);
                }
            }
            Approvers::Group { rota, .. } => {
                let mut seen_folded = BTreeSet::new();
                let eligible_on_duty: Vec<&PersonId> = registry
                    .on_duty(rota, now)
                    .into_iter()
                    .filter(|person| {
                        exclusions
                            .check_person_eligible_for_rule(
                                person,
                                &subject.sub,
                                &chain_owners,
                                hold,
                                registry,
                            )
                            .is_ok()
                            && seen_folded.insert(canonical_person_id(person))
                    })
                    .collect();
                let needed = usize::from(hold.approver_count.get());
                if eligible_on_duty.len() < needed {
                    return Err(ApprovalError::ApproverUnavailable);
                }
                if distinct_person_across_rules {
                    seats.extend(std::iter::repeat_n(eligible_on_duty, needed));
                }
            }
        }
    }
    if !every_seat_gets_a_different_person(&seats) {
        return Err(ApprovalError::ApproverUnavailable);
    }
    Ok(())
}

/// Whether each seat can be given to a different person among those it lists: a maximum
/// bipartite matching by augmenting paths. Counting the people across all seats is not
/// enough: two seats that only one person can fill stay unfillable however many others
/// are on duty for a third.
fn every_seat_gets_a_different_person(seats: &[Vec<&PersonId>]) -> bool {
    let mut holder: BTreeMap<String, usize> = BTreeMap::new();
    (0..seats.len()).all(|seat| {
        let mut tried = BTreeSet::new();
        seat_by_augmenting_path(seat, seats, &mut holder, &mut tried)
    })
}

/// Seats `seat`, moving an earlier holder to another of its seat's people when that frees
/// someone. The recursion visits each person at most once per seat placed, so it is at
/// most as deep as the number of seats.
fn seat_by_augmenting_path(
    seat: usize,
    seats: &[Vec<&PersonId>],
    holder: &mut BTreeMap<String, usize>,
    tried: &mut BTreeSet<String>,
) -> bool {
    let Some(people) = seats.get(seat) else {
        return false;
    };
    for &person in people {
        let key = canonical_person_id(person);
        if !tried.insert(key.clone()) {
            continue;
        }
        let free = match holder.get(&key).copied() {
            None => true,
            Some(other) => seat_by_augmenting_path(other, seats, holder, tried),
        };
        if free {
            holder.insert(key, seat);
            return true;
        }
    }
    false
}

/// Why a ticket became permanently void (`ADR 0012`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VoidReason {
    /// Preview digest at retry/dispatch differed from the one bound into `H` (`APR-035`).
    PreviewChanged,
    /// Recomputed `H` at verification/mint disagreed with the ticket's `H`.
    DigestMismatch,
    /// Too many invalid entry confirmation codes were submitted (`APR-Q3`).
    TooManyWrongCodes,
    /// The sole self-approving user was deactivated before redemption (`APR-097`).
    ApproverDeactivated,
    /// Explicitly voided by operator or tree revocation.
    ExplicitlyVoided,
}

/// Lifecycle state of an approval [`Ticket`] (`ADR 0012`).
///
/// Nothing transitions out of `Redeemed`, `Denied`, `Expired`, or `Void`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketState {
    /// Waiting for one or more holding rules' assertions.
    Pending,
    /// Every holding rule has collected its required distinct eligible assertions.
    Approved,
    /// Consumed once at the Token Service mint (`APR-017`, `APR-089`).
    Redeemed {
        /// Operation that consumed this approval.
        operation_id: OperationId,
        /// Timestamp of redemption.
        redeemed_at: UnixMillis,
    },
    /// Rejected by an eligible approver.
    Denied {
        /// Approver who rejected the request.
        by: PersonId,
        /// Timestamp of rejection.
        denied_at: UnixMillis,
    },
    /// Ticket clock ran out before redemption.
    Expired,
    /// Permanently invalidated.
    Void(VoidReason),
}

/// Record of one verified approver signature accepted toward a holding rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedApproval {
    /// Approver's `PersonId`.
    pub person: PersonId,
    /// Approver's signing key thumbprint (`KeyId`).
    pub key_id: KeyId,
    /// Registry credential that produced the signature. Mint and Engine retry
    /// re-resolve it, so an approval does not outlive its credential's enrolment.
    pub credential_id: CredentialId,
    /// Timestamp when the assertion was recorded.
    pub approved_at: UnixMillis,
    /// Whether the decision occurred faster than `min_read_duration` (`APR-118`).
    pub fast_decision: bool,
}

/// Progress reported after recording one valid assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketProgress {
    /// More assertions are still needed on this rule or another holding rule.
    StillPending {
        /// Number of holding rules still unsatisfied.
        unsatisfied_rules: usize,
    },
    /// Every holding rule on the ticket is now satisfied (`TicketState::Approved`).
    AllRulesApproved,
}

/// Parameters required to register a new approval [`Ticket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketSpec {
    /// Unique ticket identifier (`approval_ticket_id`).
    pub ticket_id: TicketId,
    /// Tenant namespace owning the route.
    pub tenant: Namespace,
    /// Canonical request subject; its `expires_at` must equal `created_at + effective_ttl`.
    pub subject: ApprovalSubject,
    /// Registry action classes of the target tool.
    pub action_classes: ActionClasses,
    /// Registry effect of the target tool.
    pub effect: Effect,
    /// Policy holding rules to satisfy.
    pub holds: Vec<HoldingRule>,
    /// Registration timestamp.
    pub created_at: UnixMillis,
    /// Optional asynchronous-route TTL override (capped at [`MAX_ASYNC_TTL`]).
    pub async_ttl: Option<Duration>,
    /// Maximum wrong entry-code attempts before voiding (defaults to [`MAX_WRONG_CODE_ATTEMPTS`]).
    pub max_wrong_code_attempts: u8,
    /// Minimum reading duration before flagging a rubber-stamp decision (`APR-118`).
    pub min_read_duration: Duration,
    /// Whether one person may satisfy at most one holding rule of this ticket (callers set
    /// it; use [`DEFAULT_DISTINCT_PERSON_ACROSS_RULES`], `true`, unless policy says
    /// otherwise). When `true`, registration needs enough eligible people on duty to give
    /// every approval of every group rule to a different person, and a person who already
    /// approved one group rule is refused with
    /// [`ApprovalError::DuplicateApproverAcrossRules`] on any other group rule, so a ticket
    /// with several group rules needs several distinct humans. `SelfUser` rules are not
    /// affected: their only eligible approver is the user in `sub`. Set `false` only when
    /// policy accepts one person covering several group rules.
    pub distinct_person_across_rules: bool,
}

impl TicketSpec {
    /// Computes the canonical ticket lifetime (`15m`, `30m` for two approvers,
    /// or `async_ttl` capped at `24h` on asynchronous routes; `APR-085..087`).
    ///
    /// # Errors
    /// Returns [`ApprovalError::Invalid`] if `async_ttl` is zero or exceeds [`MAX_ASYNC_TTL`].
    pub fn effective_ttl(&self) -> Result<Duration, ApprovalError> {
        if let Some(ttl) = self.async_ttl {
            if ttl.is_zero() || ttl > MAX_ASYNC_TTL {
                return Err(ApprovalError::Invalid(
                    "async_ttl must be non-zero and at most 24 hours",
                ));
            }
            return Ok(ttl);
        }
        let needs_two = self
            .holds
            .iter()
            .any(|h| h.approver_count == ApproverCount::Two);
        Ok(if needs_two {
            TWO_APPROVER_TTL
        } else {
            SINGLE_APPROVER_TTL
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IssuedChallenge {
    /// Holding rule this challenge was issued for; only an assertion for that rule may use it.
    rule: RuleId,
    /// What the challenge is signed for. The signed bytes differ by decision,
    /// and a challenge issued for one is never accepted for the other.
    decision: SignedDecision,
    issued_at: UnixMillis,
    used: bool,
}

/// Single-use, tamper-evident human approval ticket (`ADR 0012`).
#[derive(Debug, PartialEq, Eq)]
pub struct Ticket {
    ticket_id: TicketId,
    tenant: Namespace,
    subject: ApprovalSubject,
    payment: Option<PaymentConfirmation>,
    h: Sha256Digest,
    code_mode: CodeMode,
    holds: BTreeMap<RuleId, HoldingRule>,
    approvals_by_rule: BTreeMap<RuleId, BTreeMap<PersonId, RecordedApproval>>,
    challenges: BTreeMap<ChallengeId, IssuedChallenge>,
    created_at: UnixMillis,
    wrong_code_attempts: u8,
    max_wrong_code_attempts: u8,
    min_read_duration: Duration,
    distinct_person_across_rules: bool,
    fast_decision_flagged: bool,
    state: TicketState,
}

/// Output of single-use mint redemption (`Ticket::redeem_at_mint`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption {
    /// Verified request digest `H` to embed in the minted token's `approval` claim.
    pub h: Sha256Digest,
    /// Verified policy approval facts.
    pub verified_approvals: VerifiedApprovals,
    /// Ready-to-sign Receipt WAL `ApprovalUse` statement (`tatarus-wal`).
    pub approval_use: ApprovalUse,
    /// Effective code mode enforced on this ticket (`compare` or `entry`).
    pub code_mode: CodeMode,
    /// Preview binding verified at redemption.
    pub preview: PreviewBinding,
    /// Whether any approver decided faster than `min_read_duration` (`APR-118`).
    pub fast_decision_flagged: bool,
}

/// Verified caller identity presented on a retry carrying an approval ticket (`APR-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryCaller<'a> {
    /// Originating principal (`sub`) from the verified token.
    pub sub: &'a Subject,
    /// Outermost/current actor (`SpiffeId`) from the verified connection/token.
    pub actor: &'a SpiffeId,
    /// Delegation tree (`txn`) from the verified token.
    pub txn: &'a Txn,
}

impl Ticket {
    /// Register a financial ticket that requires Secure Payment Confirmation on
    /// every assertion. The Token Service selects the route before issuing any
    /// challenge. Never retry a rejected payment with the ordinary constructor.
    ///
    /// # Errors
    /// Rejects route or payment mismatches in addition to [`Self::register`] errors.
    pub fn register_payment(
        spec: TicketSpec,
        route: &PaymentRoute,
        registry: &Registry,
        exclusions: &ExclusionContext,
    ) -> Result<Self, ApprovalError> {
        let payment = PaymentConfirmation::bind(&spec, route, registry)?;
        let mut ticket = Self::register(spec, registry, exclusions)?;
        ticket.payment = Some(payment);
        Ok(ticket)
    }

    /// The immutable payment policy, if this ticket requires native confirmation.
    #[must_use]
    pub const fn payment(&self) -> Option<&PaymentConfirmation> {
        self.payment.as_ref()
    }

    /// Registers a new pending [`Ticket`] after validating `H`, TTL, separation-of-duties
    /// actors in `&Registry`, and on-duty rota availability (`APR-115`, `APR-116`).
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if any structural, eligibility, or rota check fails.
    pub fn register(
        spec: TicketSpec,
        registry: &Registry,
        exclusions: &ExclusionContext,
    ) -> Result<Self, ApprovalError> {
        if spec.holds.is_empty() {
            return Err(ApprovalError::Invalid(
                "at least one holding rule is required",
            ));
        }
        if spec.created_at.as_millis() <= 0 {
            return Err(ApprovalError::Invalid("created_at must be positive"));
        }
        if spec.max_wrong_code_attempts == 0 {
            return Err(ApprovalError::Invalid(
                "max_wrong_code_attempts must be at least 1",
            ));
        }
        if let tatarus_canon::Value::Object(arg_map) = &spec.subject.arguments
            && arg_map.len() > MAX_DISPLAY_ARGUMENTS
        {
            return Err(ApprovalError::Invalid(
                "arguments exceed maximum displayable argument count",
            ));
        }
        let ttl = spec.effective_ttl()?;
        let expected_expiry = spec.created_at.plus(ttl);
        if spec.subject.expires_at != expected_expiry {
            return Err(ApprovalError::Invalid(
                "subject.expires_at must equal created_at + effective_ttl",
            ));
        }

        let mut holds_map = BTreeMap::new();
        for hold in &spec.holds {
            if holds_map.insert(hold.rule.clone(), hold.clone()).is_some() {
                return Err(ApprovalError::Invalid("duplicate rule in TicketSpec.holds"));
            }
        }
        let hold_keys: BTreeSet<RuleId> = holds_map.keys().cloned().collect();
        if hold_keys != spec.subject.holding_rules {
            return Err(ApprovalError::Invalid(
                "subject.holding_rules must match TicketSpec.holds exactly",
            ));
        }

        check_on_duty_availability(
            registry,
            &spec.holds,
            &spec.subject,
            exclusions,
            spec.distinct_person_across_rules,
            spec.created_at,
        )?;

        let h = spec.subject.digest()?;
        let code_mode = effective_code_mode(&spec.action_classes, spec.effect, &spec.holds);
        let approvals_by_rule = holds_map
            .keys()
            .map(|r| (r.clone(), BTreeMap::new()))
            .collect();

        Ok(Self {
            ticket_id: spec.ticket_id,
            tenant: spec.tenant,
            subject: spec.subject,
            payment: None,
            h,
            code_mode,
            holds: holds_map,
            approvals_by_rule,
            challenges: BTreeMap::new(),
            created_at: spec.created_at,
            wrong_code_attempts: 0,
            max_wrong_code_attempts: spec.max_wrong_code_attempts,
            min_read_duration: spec.min_read_duration,
            distinct_person_across_rules: spec.distinct_person_across_rules,
            fast_decision_flagged: false,
            state: TicketState::Pending,
        })
    }

    /// Ticket identifier.
    #[must_use]
    pub fn ticket_id(&self) -> &TicketId {
        &self.ticket_id
    }

    /// Tenant namespace.
    #[must_use]
    pub fn tenant(&self) -> &Namespace {
        &self.tenant
    }

    /// UTC day index (`unix_ms / 86_400_000`) when this ticket was registered.
    #[must_use]
    pub fn created_utc_day(&self) -> u64 {
        utc_day_for(self.created_at)
    }

    /// Stored canonical approval subject.
    #[must_use]
    pub const fn subject(&self) -> &ApprovalSubject {
        &self.subject
    }

    /// Pinned request digest `H`.
    #[must_use]
    pub const fn h(&self) -> &Sha256Digest {
        &self.h
    }

    /// Effective code mode (`Compare` or `Entry`).
    #[must_use]
    pub const fn code_mode(&self) -> CodeMode {
        self.code_mode
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> &TicketState {
        &self.state
    }

    /// Holding rules keyed by [`RuleId`].
    #[must_use]
    pub const fn holds(&self) -> &BTreeMap<RuleId, HoldingRule> {
        &self.holds
    }

    /// Recorded verified approvals per holding rule.
    #[must_use]
    pub const fn approvals_by_rule(
        &self,
    ) -> &BTreeMap<RuleId, BTreeMap<PersonId, RecordedApproval>> {
        &self.approvals_by_rule
    }

    /// Number of wrong entry codes submitted so far.
    #[must_use]
    pub const fn wrong_code_attempts(&self) -> u8 {
        self.wrong_code_attempts
    }

    /// Whether any approver decided faster than `min_read_duration` (`APR-118`).
    #[must_use]
    pub const fn fast_decision_flagged(&self) -> bool {
        self.fast_decision_flagged
    }

    /// Whether the user in `sub` is permitted to approve every rule on this ticket
    /// (true iff every holding rule uses `Approvers::SelfUser`).
    #[must_use]
    pub fn user_may_approve(&self) -> bool {
        self.holds
            .values()
            .all(|h| matches!(h.approvers, Approvers::SelfUser))
    }

    fn refresh_expiry(&mut self, now: UnixMillis) -> Result<(), ApprovalError> {
        if matches!(self.state, TicketState::Pending | TicketState::Approved)
            && now >= self.subject.expires_at
        {
            self.state = TicketState::Expired;
        }
        match &self.state {
            TicketState::Expired => Err(ApprovalError::Expired),
            TicketState::Denied { .. } => Err(ApprovalError::Denied),
            TicketState::Redeemed { .. } => Err(ApprovalError::AlreadyRedeemed),
            TicketState::Void(reason) => Err(ApprovalError::Void(*reason)),
            TicketState::Pending | TicketState::Approved => Ok(()),
        }
    }

    /// Mints a fresh single-use WebAuthn challenge to **approve**
    /// (`CHALLENGE_TTL = 5 minutes`) when the signing page loads (`ADR 0012`,
    /// `APR-032`, `APR-088`). Use [`Ticket::issue_denial_challenge`] for a denial.
    ///
    /// The challenge is stored with `rule`, the holding rule the signing page is
    /// collecting an approval for, and [`Ticket::record_assertion`] accepts it only
    /// for an assertion naming that rule. The rule is not part of the challenge
    /// preimage, so the signed bytes are unchanged.
    ///
    /// Returns `(challenge_id, base64url_challenge)`.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the ticket is not `Pending`, has expired,
    /// `rule` does not hold this ticket ([`ApprovalError::UnknownHoldingRule`]),
    /// or the random source fails.
    pub fn issue_challenge(
        &mut self,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<(ChallengeId, String), ApprovalError> {
        self.issue_challenge_for(SignedDecision::Approve, rule, now)
    }

    /// Mints a fresh single-use WebAuthn challenge to **deny**. It has the
    /// limits and the rule binding of [`Ticket::issue_challenge`], and a
    /// different domain tag in its preimage, so the signature over it is a
    /// denial and cannot be presented as an approval.
    ///
    /// Returns `(challenge_id, base64url_challenge)`.
    ///
    /// # Errors
    /// Those of [`Ticket::issue_challenge`].
    pub fn issue_denial_challenge(
        &mut self,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<(ChallengeId, String), ApprovalError> {
        self.issue_challenge_for(SignedDecision::Deny, rule, now)
    }

    fn issue_challenge_for(
        &mut self,
        decision: SignedDecision,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<(ChallengeId, String), ApprovalError> {
        self.refresh_expiry(now)?;
        if !matches!(self.state, TicketState::Pending) {
            return Err(ApprovalError::NotPending);
        }
        if !self.holds.contains_key(rule) {
            return Err(ApprovalError::UnknownHoldingRule);
        }
        // Evict expired unused challenges so page reloads cannot exhaust memory.
        self.challenges.retain(|_, ch| {
            ch.used || (now >= ch.issued_at && now.since(ch.issued_at) <= CHALLENGE_TTL)
        });
        let unused_count = self.challenges.values().filter(|c| !c.used).count();
        if unused_count >= MAX_CHALLENGES_PER_TICKET {
            return Err(ApprovalError::Invalid(
                "too many active challenges open on one ticket",
            ));
        }
        let id = ChallengeId(random_array::<32>().map_err(|_| ApprovalError::Crypto)?);
        let encoded = encoded_challenge_for(decision, &id, &self.h);
        self.challenges.insert(
            id,
            IssuedChallenge {
                rule: rule.clone(),
                decision,
                issued_at: now,
                used: false,
            },
        );
        Ok((id, encoded))
    }

    /// Look up an unused, live **approval** challenge issued for this exact
    /// holding rule. This lookup does not consume the challenge.
    ///
    /// # Errors
    /// Returns [`ApprovalError::ChallengeInvalid`] on a missing, used,
    /// mismatched or stale challenge, and on one issued to deny.
    pub fn challenge_issued_at(
        &self,
        id: ChallengeId,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<UnixMillis, ApprovalError> {
        self.live_challenge(SignedDecision::Approve, id, rule, now)
    }

    /// Look up an unused, live **denial** challenge issued for this exact
    /// holding rule. This lookup does not consume the challenge.
    ///
    /// # Errors
    /// Returns [`ApprovalError::ChallengeInvalid`] on a missing, used,
    /// mismatched or stale challenge, and on one issued to approve.
    pub fn denial_challenge_issued_at(
        &self,
        id: ChallengeId,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<UnixMillis, ApprovalError> {
        self.live_challenge(SignedDecision::Deny, id, rule, now)
    }

    fn live_challenge(
        &self,
        decision: SignedDecision,
        id: ChallengeId,
        rule: &RuleId,
        now: UnixMillis,
    ) -> Result<UnixMillis, ApprovalError> {
        let ch = self
            .challenges
            .get(&id)
            .ok_or(ApprovalError::ChallengeInvalid)?;
        if ch.used
            || ch.decision != decision
            || &ch.rule != rule
            || now < ch.issued_at
            || now.since(ch.issued_at) > CHALLENGE_TTL
        {
            return Err(ApprovalError::ChallengeInvalid);
        }
        Ok(ch.issued_at)
    }

    /// Pre-checks non-mutating invariants for an assertion before committing
    /// durable authenticator counters or in-memory `signCount` values: ticket
    /// must be `Pending` and unexpired at `now`, the holding rule must exist,
    /// and an approval must not duplicate an existing approver on the rule or
    /// across group rules when distinct approvers are required.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] matching [`Self::record_assertion`] on those
    /// preconditions without mutating challenge usage or wrong-code counters.
    pub fn precheck_assertion(
        &self,
        rule: &RuleId,
        person: &PersonId,
        is_approval: bool,
        now: UnixMillis,
    ) -> Result<(), ApprovalError> {
        match &self.state {
            TicketState::Expired => return Err(ApprovalError::Expired),
            TicketState::Denied { .. } => return Err(ApprovalError::Denied),
            TicketState::Redeemed { .. } => return Err(ApprovalError::AlreadyRedeemed),
            TicketState::Void(reason) => return Err(ApprovalError::Void(*reason)),
            TicketState::Approved => return Err(ApprovalError::NotPending),
            TicketState::Pending => {}
        }
        if now >= self.subject.expires_at {
            return Err(ApprovalError::Expired);
        }
        let Some(hold) = self.holds.get(rule) else {
            return Err(ApprovalError::UnknownHoldingRule);
        };
        if is_approval {
            let folded = canonical_person_id(person);
            if self.approvals_by_rule.get(&hold.rule).is_some_and(|m| {
                m.keys()
                    .any(|existing| canonical_person_id(existing) == folded)
            }) {
                return Err(ApprovalError::DuplicateApproverForRule);
            }
            let competes_across_rules = match hold.approvers {
                Approvers::Group { .. } => true,
                Approvers::SelfUser => false,
            };
            if self.distinct_person_across_rules
                && competes_across_rules
                && self.approvals_by_rule.values().any(|m| {
                    m.keys()
                        .any(|existing| canonical_person_id(existing) == folded)
                })
            {
                return Err(ApprovalError::DuplicateApproverAcrossRules);
            }
        }
        Ok(())
    }

    /// Returns whether `id` has been consumed.
    #[must_use]
    pub fn is_challenge_used(&self, id: ChallengeId) -> bool {
        self.challenges.get(&id).is_some_and(|ch| ch.used)
    }

    /// Approvers who may receive this rule's independent notice at `now`.
    /// Apply the same exclusions as the decision, including linked trees.
    ///
    /// # Errors
    /// Returns an error if actor ownership or the holding rule cannot be resolved.
    pub fn eligible_recipients(
        &self,
        rule: &RuleId,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<BTreeSet<PersonId>, ApprovalError> {
        let hold = self
            .holds
            .get(rule)
            .ok_or(ApprovalError::UnknownHoldingRule)?;
        let owners = exclusions.chain_owners(&self.subject, registry)?;
        let eligible = |person: &PersonId| {
            exclusions
                .check_person_eligible_for_rule(person, &self.subject.sub, &owners, hold, registry)
                .is_ok()
        };
        Ok(match &hold.approvers {
            Approvers::Group { rota, .. } => registry
                .on_duty(rota, now)
                .into_iter()
                .filter(|person| eligible(person))
                .cloned()
                .collect(),
            Approvers::SelfUser => registry
                .approvers()
                .iter()
                .filter(|approver| eligible(&approver.person))
                .map(|approver| approver.person.clone())
                .collect(),
        })
    }

    /// Records a cryptographically verified WebAuthn assertion toward one holding rule.
    ///
    /// Enforces challenge single-use & 5-minute TTL, that the challenge was issued for
    /// the rule the assertion names, constant-time `H` equality, entry-code
    /// verification with brute-force voiding, separation-of-duties eligibility, and
    /// distinct-person two-approver thresholds (across rules too, unless the ticket
    /// sets [`TicketSpec::distinct_person_across_rules`] to `false`).
    ///
    /// # Errors
    /// Returns [`ApprovalError`] on any violation; voids the ticket on `H` mismatch
    /// or once `wrong_code_attempts` reaches `max_wrong_code_attempts`.
    pub fn record_assertion(
        &mut self,
        verified: VerifiedAssertion,
        typed_entry_code: Option<&str>,
        entry_key: Option<&EntryCodeKey>,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<TicketProgress, ApprovalError> {
        self.record_assertion_inner(
            verified,
            typed_entry_code,
            entry_key,
            None,
            Duration::ZERO,
            registry,
            exclusions,
            now,
        )
    }

    /// Records a cryptographically verified WebAuthn assertion while allowing a
    /// previous-day [`EntryCodeKey`] during a bounded cross-midnight UTC grace window
    /// (`AG-AUD-058`).
    ///
    /// `previous_entry_key` is accepted **only** when the ticket was created on
    /// UTC day `D`, `now` falls on UTC day `D + 1`, `duration_since_utc_midnight(now) < grace_window`,
    /// `grace_window <= DEFAULT_CROSS_MIDNIGHT_GRACE`, and `previous_entry_key`
    /// matches tenant `self.tenant()` and day `D`.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] on any violation; voids the ticket on `H` mismatch
    /// or once `wrong_code_attempts` reaches `max_wrong_code_attempts`.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit current and previous-day EntryCodeKeys keep rotation and grace boundaries auditable."
    )]
    pub fn record_assertion_with_grace(
        &mut self,
        verified: VerifiedAssertion,
        typed_entry_code: Option<&str>,
        current_entry_key: Option<&EntryCodeKey>,
        previous_entry_key: Option<&EntryCodeKey>,
        grace_window: Duration,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<TicketProgress, ApprovalError> {
        self.record_assertion_inner(
            verified,
            typed_entry_code,
            current_entry_key,
            previous_entry_key,
            grace_window,
            registry,
            exclusions,
            now,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Shared internal implementation for record_assertion and record_assertion_with_grace."
    )]
    fn record_assertion_inner(
        &mut self,
        verified: VerifiedAssertion,
        typed_entry_code: Option<&str>,
        current_entry_key: Option<&EntryCodeKey>,
        previous_entry_key: Option<&EntryCodeKey>,
        grace_window: Duration,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<TicketProgress, ApprovalError> {
        self.refresh_expiry(now)?;
        if !matches!(self.state, TicketState::Pending) {
            return Err(ApprovalError::NotPending);
        }
        if !constant_time_eq(verified.h().as_bytes(), self.h.as_bytes()) {
            self.state = TicketState::Void(VoidReason::DigestMismatch);
            return Err(ApprovalError::DigestMismatch);
        }
        // Both entry-key paths reach this check. An assertion verified through
        // another endpoint must never change the ceremony selected at registration.
        if verified.payment_binding != self.payment().map(PaymentConfirmation::binding)
            || self
                .payment()
                .is_some_and(|payment| !payment.accepts(&verified))
        {
            return Err(ApprovalError::ChallengeInvalid);
        }
        let Some(hold) = self.holds.get(verified.rule_id()).cloned() else {
            return Err(ApprovalError::UnknownHoldingRule);
        };

        // Check challenge existence, unused status, and 5-minute freshness (`APR-088`).
        let issued_at =
            self.challenge_issued_at(verified.challenge_id(), verified.rule_id(), now)?;

        rebind_credential(&verified, registry)?;

        // Check eligibility BEFORE consuming code attempts so an ineligible outsider
        // cannot burn a legitimate approver's wrong-code budget!
        let chain_owners = exclusions.chain_owners(&self.subject, registry)?;
        exclusions
            .check_person_eligible_for_rule(
                verified.person(),
                &self.subject.sub,
                &chain_owners,
                &hold,
                registry,
            )
            .map_err(ApprovalError::NotEligible)?;

        let verified_person_folded = canonical_person_id(verified.person());
        if self.approvals_by_rule.get(&hold.rule).is_some_and(|m| {
            m.keys()
                .any(|existing| canonical_person_id(existing) == verified_person_folded)
        }) {
            return Err(ApprovalError::DuplicateApproverForRule);
        }
        // Refused before the challenge is consumed, like the same-rule duplicate above.
        // Only group holds compete: the sole person eligible for a `SelfUser` hold is the
        // user in `sub`, whom every group hold excludes, so one user satisfying several
        // self-approval rules is one consent to one `H`, not a shortage of people. The
        // match is exhaustive so that a new kind of approver must be placed on one side.
        let competes_across_rules = match hold.approvers {
            Approvers::Group { .. } => true,
            Approvers::SelfUser => false,
        };
        if self.distinct_person_across_rules
            && competes_across_rules
            && self.approvals_by_rule.values().any(|m| {
                m.keys()
                    .any(|existing| canonical_person_id(existing) == verified_person_folded)
            })
        {
            return Err(ApprovalError::DuplicateApproverAcrossRules);
        }

        // Consume the single-use WebAuthn challenge now that a verified, eligible
        // approver presented a signature over it.
        if let Some(ch) = self.challenges.get_mut(&verified.challenge_id()) {
            ch.used = true;
        }

        // Enforce keyed entry code when required (`APR-033`, `APR-068`, `AG-AUD-058`).
        if self.code_mode == CodeMode::Entry {
            if current_entry_key.is_none() && previous_entry_key.is_none() {
                return Err(ApprovalError::EntryCodeInvalid);
            }
            if current_entry_key
                .and_then(EntryCodeKey::tenant)
                .is_some_and(|t| t != &self.tenant)
                || previous_entry_key
                    .and_then(EntryCodeKey::tenant)
                    .is_some_and(|t| t != &self.tenant)
            {
                return Err(ApprovalError::EntryCodeInvalid);
            }
            let created_day = self.created_utc_day();
            let current_ok = current_entry_key.is_some_and(|key| {
                typed_entry_code
                    .is_some_and(|typed| key.verify_at(&self.h, typed, created_day, now))
            });
            let grace_ok = !current_ok
                && !grace_window.is_zero()
                && grace_window <= DEFAULT_CROSS_MIDNIGHT_GRACE
                && utc_day_for(now) == created_day.saturating_add(1)
                && duration_since_utc_midnight(now) < grace_window
                && previous_entry_key.is_some_and(|prev| {
                    prev.utc_day().is_none_or(|d| d == created_day)
                        && typed_entry_code
                            .is_some_and(|typed| prev.verify_at(&self.h, typed, created_day, now))
                });
            if !current_ok && !grace_ok {
                self.wrong_code_attempts = self.wrong_code_attempts.saturating_add(1);
                if self.wrong_code_attempts >= self.max_wrong_code_attempts {
                    self.state = TicketState::Void(VoidReason::TooManyWrongCodes);
                    return Err(ApprovalError::Void(VoidReason::TooManyWrongCodes));
                }
                return Err(ApprovalError::EntryCodeInvalid);
            }
        }

        let fast_decision = now.since(issued_at) < self.min_read_duration;
        if fast_decision {
            self.fast_decision_flagged = true;
        }

        if let Some(rule_map) = self.approvals_by_rule.get_mut(&hold.rule) {
            rule_map.insert(
                verified.person().clone(),
                RecordedApproval {
                    person: verified.person().clone(),
                    key_id: verified.key_id().clone(),
                    credential_id: verified.credential_id().clone(),
                    approved_at: now,
                    fast_decision,
                },
            );
        }

        let unsatisfied_rules = self.unsatisfied_rule_count();
        if unsatisfied_rules == 0 {
            self.state = TicketState::Approved;
            Ok(TicketProgress::AllRulesApproved)
        } else {
            Ok(TicketProgress::StillPending { unsatisfied_rules })
        }
    }

    /// Records an explicit human denial from an eligible approver, moving the
    /// ticket irreversibly to [`TicketState::Denied`].
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the ticket is not pending or the person is
    /// not eligible for `rule_id`.
    pub fn deny(
        &mut self,
        person: &PersonId,
        rule_id: &RuleId,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<(), ApprovalError> {
        self.refresh_expiry(now)?;
        if !matches!(self.state, TicketState::Pending) {
            return Err(ApprovalError::NotPending);
        }
        let Some(hold) = self.holds.get(rule_id) else {
            return Err(ApprovalError::UnknownHoldingRule);
        };
        let chain_owners = exclusions.chain_owners(&self.subject, registry)?;
        exclusions
            .check_person_eligible_for_rule(
                person,
                &self.subject.sub,
                &chain_owners,
                hold,
                registry,
            )
            .map_err(ApprovalError::NotEligible)?;
        self.state = TicketState::Denied {
            by: person.clone(),
            denied_at: now,
        };
        Ok(())
    }

    /// Records a denial that an eligible approver **signed**, moving the ticket
    /// irreversibly to [`TicketState::Denied`].
    ///
    /// The decision is not an argument: it is the type of `verified`, which
    /// only a signature over the denial challenge produces. The challenge must
    /// be one this ticket issued to deny, for the rule the denial names, unused
    /// and live; it is consumed. The signing credential must still be bound to
    /// the same person and key in `registry`, as for an approval: a denial
    /// verified against an earlier Registry, by a credential since removed or
    /// re-keyed, ends nothing.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the ticket is not pending, the digest or the
    /// challenge does not match, the credential is no longer bound to the
    /// person and key in `registry`, or the person is not eligible for the
    /// rule. A digest mismatch voids the ticket, as it does for an approval.
    pub fn deny_signed(
        &mut self,
        verified: &VerifiedDenial,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<(), ApprovalError> {
        self.refresh_expiry(now)?;
        if !matches!(self.state, TicketState::Pending) {
            return Err(ApprovalError::NotPending);
        }
        if !constant_time_eq(verified.h().as_bytes(), self.h.as_bytes()) {
            self.state = TicketState::Void(VoidReason::DigestMismatch);
            return Err(ApprovalError::DigestMismatch);
        }
        // The ceremony chosen at registration holds for a denial too: a
        // payment ticket takes the browser's payment confirmation only.
        let witness = verified.witness();
        if witness.payment_binding != self.payment().map(PaymentConfirmation::binding)
            || self
                .payment()
                .is_some_and(|payment| !payment.accepts(witness))
        {
            return Err(ApprovalError::ChallengeInvalid);
        }
        self.denial_challenge_issued_at(verified.challenge_id(), verified.rule_id(), now)?;
        rebind_credential(witness, registry)?;
        self.deny(
            verified.person(),
            verified.rule_id(),
            registry,
            exclusions,
            now,
        )?;
        if let Some(ch) = self.challenges.get_mut(&verified.challenge_id()) {
            ch.used = true;
        }
        Ok(())
    }

    /// Handles a user/approver deactivation event (`APR-097`), purging any
    /// unredeemed approval recorded by `person`.
    ///
    /// If the ticket has already been `Redeemed`, historical records are untouched.
    /// If a `SelfUser` approver is deactivated while unredeemed, the ticket is
    /// voided; if a group approver's removal drops a rule below its threshold,
    /// an `Approved` ticket reverts to `Pending`.
    pub fn deactivate_person(&mut self, person: &PersonId, registry: &Registry) {
        if !matches!(self.state, TicketState::Pending | TicketState::Approved) {
            return;
        }
        if let Subject::User(sub_user) = &self.subject.sub
            && registry
                .approver_by_person(person)
                .and_then(|e| e.user.as_ref())
                == Some(sub_user)
            && self
                .holds
                .values()
                .any(|h| matches!(h.approvers, Approvers::SelfUser))
        {
            self.state = TicketState::Void(VoidReason::ApproverDeactivated);
            return;
        }
        let target_folded = canonical_person_id(person);
        for rule_map in self.approvals_by_rule.values_mut() {
            rule_map.retain(|existing, _| canonical_person_id(existing) != target_folded);
        }
        if matches!(self.state, TicketState::Approved) && self.unsatisfied_rule_count() > 0 {
            self.state = TicketState::Pending;
        }
    }

    /// Explicitly voids an unredeemed (`Pending` or `Approved`) ticket due to
    /// operator action, tree revocation, or queue shedding (`#92-M2`).
    ///
    /// Terminal states (`Expired`, `Denied`, `Redeemed`, `Void`) are strictly
    /// absorbing and return their corresponding [`ApprovalError`].
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the ticket is already in a terminal state.
    pub fn void(&mut self) -> Result<(), ApprovalError> {
        self.void_with_reason(VoidReason::ExplicitlyVoided)
    }

    /// Transitions an unredeemed (`Pending` or `Approved`) ticket to
    /// [`TicketState::Void`] with `reason`, preserving absorbing terminal states.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the ticket is already in a terminal state.
    pub fn void_with_reason(&mut self, reason: VoidReason) -> Result<(), ApprovalError> {
        match &self.state {
            TicketState::Pending | TicketState::Approved => {
                self.challenges.clear();
                self.state = TicketState::Void(reason);
                Ok(())
            }
            TicketState::Expired => Err(ApprovalError::Expired),
            TicketState::Denied { .. } => Err(ApprovalError::Denied),
            TicketState::Redeemed { .. } => Err(ApprovalError::AlreadyRedeemed),
            TicketState::Void(existing) => Err(ApprovalError::Void(*existing)),
        }
    }

    /// Recomputes `H` and verifies all standing invariants for the Engine on retry
    /// (`APR-034`, `APR-035`, `APR-041`, `APR-051`, `APR-094`, `APR-095`),
    /// returning [`VerifiedApprovals`] for `tatarus-policy` evaluation.
    ///
    /// Does **not** mark the ticket redeemed — single-use consumption happens
    /// atomically at [`Ticket::redeem_at_mint`].
    ///
    /// # Errors
    /// Returns [`ApprovalError`] and voids the ticket if the preview or `H` drifted.
    pub fn verify_for_engine(
        &mut self,
        recomputed_subject: &ApprovalSubject,
        caller: RetryCaller<'_>,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<VerifiedApprovals, ApprovalError> {
        self.refresh_expiry(now)?;
        if caller.sub != &self.subject.sub
            || caller.txn != &self.subject.txn
            || self.subject.actor_chain.last() != Some(caller.actor)
        {
            return Err(ApprovalError::CallerMismatch);
        }
        self.verify_recomputed_and_standing(recomputed_subject, registry, exclusions)?;
        Ok(VerifiedApprovals::from_verified_assertions(
            self.holds.keys().cloned(),
        ))
    }

    /// Single-use Token Service mint redemption (`ADR 0012`, `APR-017`, `APR-036`, `APR-052`, `APR-089`).
    ///
    /// Independently recomputes `H` from `recomputed_subject`, checks preview
    /// equality, re-verifies every approver's live revocation and group-membership
    /// standing and that the Registry still binds the signing credential to the same
    /// person and key (a withdrawn approval reverts the ticket to `Pending`), transitions
    /// the ticket irreversibly to `TicketState::Redeemed`, and emits [`Redemption`]
    /// containing the [`ApprovalUse`] WAL statement.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if already redeemed, expired, void, unapproved,
    /// mismatched on `H`/preview, or if an approver lost eligibility mid-flight.
    pub fn redeem_at_mint(
        &mut self,
        recomputed_subject: &ApprovalSubject,
        operation_id: OperationId,
        registry: &Registry,
        exclusions: &ExclusionContext,
        now: UnixMillis,
    ) -> Result<Redemption, ApprovalError> {
        self.refresh_expiry(now)?;
        self.verify_recomputed_and_standing(recomputed_subject, registry, exclusions)?;

        // Collect unique (PersonId, KeyId) across all satisfied rules for the WAL record,
        // folding ASCII case so case-variant spellings never emit duplicate WAL approvers.
        let mut by_person_folded: BTreeMap<String, (PersonId, KeyId)> = BTreeMap::new();
        for rule_map in self.approvals_by_rule.values() {
            for rec in rule_map.values() {
                by_person_folded
                    .entry(canonical_person_id(&rec.person))
                    .or_insert_with(|| (rec.person.clone(), rec.key_id.clone()));
            }
        }
        let wal_vec: Vec<WalApprover> = by_person_folded
            .into_values()
            .map(|(person, key_id)| WalApprover { person, key_id })
            .collect();
        let wal_approvers = WalApprovers::new(wal_vec)
            .map_err(|_| ApprovalError::Invalid("distinct approver count exceeds WAL bound"))?;

        let approval_use = ApprovalUse {
            ticket_id: self.ticket_id.clone(),
            h: self.h,
            txn: self.subject.txn.clone(),
            approvers: wal_approvers,
            time: now,
            operation_id: operation_id.clone(),
        };
        let verified_approvals =
            VerifiedApprovals::from_verified_assertions(self.holds.keys().cloned());

        self.state = TicketState::Redeemed {
            operation_id,
            redeemed_at: now,
        };

        Ok(Redemption {
            h: self.h,
            verified_approvals,
            approval_use,
            code_mode: self.code_mode,
            preview: self.subject.preview,
            fast_decision_flagged: self.fast_decision_flagged,
        })
    }

    fn verify_recomputed_and_standing(
        &mut self,
        recomputed_subject: &ApprovalSubject,
        registry: &Registry,
        exclusions: &ExclusionContext,
    ) -> Result<(), ApprovalError> {
        // Check preview change first so retry preview drift voids with the exact reason (`APR-035`).
        if recomputed_subject.preview != self.subject.preview {
            self.state = TicketState::Void(VoidReason::PreviewChanged);
            return Err(ApprovalError::Void(VoidReason::PreviewChanged));
        }
        let recomputed_h = recomputed_subject.digest()?;
        if !constant_time_eq(recomputed_h.as_bytes(), self.h.as_bytes()) {
            self.state = TicketState::Void(VoidReason::DigestMismatch);
            return Err(ApprovalError::DigestMismatch);
        }
        if !matches!(self.state, TicketState::Approved) {
            return Err(ApprovalError::NotApproved);
        }

        // Re-verify live standing of every recorded approver (`APR-094`, `APR-095`).
        let chain_owners = exclusions.chain_owners(&self.subject, registry)?;
        let mut withdrawn: Vec<(RuleId, PersonId)> = Vec::new();
        for (rule_id, rule_map) in &self.approvals_by_rule {
            let Some(hold) = self.holds.get(rule_id) else {
                return Err(ApprovalError::UnknownHoldingRule);
            };
            for rec in rule_map.values() {
                let person = &rec.person;
                if exclusions.is_person_revoked(person, registry)
                    || exclusions
                        .check_person_eligible_for_rule(
                            person,
                            &self.subject.sub,
                            &chain_owners,
                            hold,
                            registry,
                        )
                        .is_err()
                    || !credential_still_binds(registry, rec)
                {
                    withdrawn.push((rule_id.clone(), person.clone()));
                }
            }
        }
        if !withdrawn.is_empty() {
            for (rule_id, person) in withdrawn {
                if let Some(rule_map) = self.approvals_by_rule.get_mut(&rule_id) {
                    let _ = rule_map.remove(&person);
                }
            }
            if self.unsatisfied_rule_count() > 0 {
                self.state = TicketState::Pending;
                return Err(ApprovalError::NotApproved);
            }
        }
        Ok(())
    }

    fn unsatisfied_rule_count(&self) -> usize {
        self.holds
            .iter()
            .filter(|(rule_id, hold)| {
                let have = self
                    .approvals_by_rule
                    .get(*rule_id)
                    .map_or(0, BTreeMap::len);
                have < usize::from(hold.approver_count.get())
            })
            .count()
    }
}

/// Whether `registry` still binds the credential that signed `rec` to the same
/// unrevoked person and the same signing key (`APR-094`, CCA-032). A credential
/// that was removed, re-enrolled under another person, or re-keyed no longer
/// vouches for the approval it signed. `!approver.revoked` repeats the caller's
/// `is_person_revoked` test on purpose: this function must not vouch for a revoked
/// approver whatever its caller checked first.
fn credential_still_binds(registry: &Registry, rec: &RecordedApproval) -> bool {
    registry
        .approver_by_credential_id(&rec.credential_id)
        .is_some_and(|(approver, credential)| {
            !approver.revoked
                && approver
                    .person
                    .as_str()
                    .eq_ignore_ascii_case(rec.person.as_str())
                && credential.public_key.key_id() == rec.key_id
        })
}

/// Re-binds the `(credential_id, person, key_id)` of a verified signature against
/// THIS `registry` before it may change a ticket, so a signature verified against
/// an older or rotated Registry snapshot is refused (`APR-094`, CCA-032). Both
/// decisions take this check: an approval at recording, a denial before it ends
/// the ticket. A credential that was removed, re-enrolled under another person or
/// re-keyed, or whose approver is revoked, decides nothing.
fn rebind_credential(
    verified: &VerifiedAssertion,
    registry: &Registry,
) -> Result<(), ApprovalError> {
    let Some((reg_approver, reg_cred)) =
        registry.approver_by_credential_id(verified.credential_id())
    else {
        return Err(ApprovalError::NotEligible(
            "credential is not enrolled in the active Registry",
        ));
    };
    if reg_approver.revoked
        || !reg_approver
            .person
            .as_str()
            .eq_ignore_ascii_case(verified.person().as_str())
        || &reg_cred.public_key.key_id() != verified.key_id()
    {
        return Err(ApprovalError::NotEligible(
            "credential binding does not match active Registry entry",
        ));
    }
    Ok(())
}

/// Protocol surface on which a held call arrived (`APR-055..060`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolSurface {
    /// Modern MCP revision `2026-07-28`.
    Mcp2026_07_28,
    /// Legacy MCP revision `2025-11-25`.
    Mcp2025_11_25,
    /// Older MCP revisions or A2A routes.
    LegacyMcpOrA2a,
}

/// Caller-facing pause signal constructed for a pending [`Ticket`] (`APR-055..060`).
///
/// Group approvals (`PauseSignal::GroupPending`) **never** carry an approval
/// URL link so a requesting user is never handed a link that will reject them (`APR-060`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseSignal {
    /// MCP `2026-07-28` `input-required` result with URL-mode elicitation (`APR-055`).
    McpInputRequiredUrlElicitation {
        /// Ticket identifier.
        ticket_id: TicketId,
        /// Approval Verifier URL for the user in `sub`.
        approval_url: String,
    },
    /// MCP `2025-11-25` error `-32042` (`URL elicitation required`, `APR-056`).
    McpUrlElicitationError {
        /// Always `-32042` ([`JSONRPC_URL_ELICITATION_REQUIRED`]).
        jsonrpc_code: i32,
        /// Ticket identifier.
        ticket_id: TicketId,
        /// Approval Verifier URL for the user in `sub`.
        approval_url: String,
    },
    /// Group approval pending (`-32080`, `approval_pending_group`, `APR-057`, `APR-060`).
    ///
    /// Carries **no** URL link; orchestrators checkpoint and poll after `poll_after_ms`.
    GroupPending {
        /// Always `-32080` ([`JSONRPC_REFUSAL`]).
        jsonrpc_code: i32,
        /// Always [`Reason::ApprovalPendingGroup`].
        reason: Reason,
        /// Ticket identifier.
        ticket_id: TicketId,
        /// Primary approver group name.
        approver_group: GroupName,
        /// Recommended polling interval in milliseconds.
        poll_after_ms: u64,
    },
    /// Older MCP revisions and A2A refusal carrying the ticket and approval link (`APR-059`).
    RefusalWithLink {
        /// Always [`Reason::ApprovalRequired`].
        reason: Reason,
        /// Ticket identifier.
        ticket_id: TicketId,
        /// Approval Verifier URL for the user in `sub`.
        approval_url: String,
    },
}

fn is_valid_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\\'])
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || !host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    if let Some(port) = port_opt
        && (port.is_empty()
            || port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return false;
    }
    true
}

/// Builds the protocol-appropriate [`PauseSignal`] for a pending [`Ticket`] (`APR-055..060`).
///
/// # Errors
/// Returns [`ApprovalError::Invalid`] if `verifier_origin` is not a strict
/// `https://<host>[:<port>]` origin, or [`ApprovalError::NotPending`] if the
/// ticket is no longer pending.
pub fn pause_signal_for_ticket(
    ticket: &Ticket,
    surface: ProtocolSurface,
    verifier_origin: &str,
    poll_after_ms: u64,
) -> Result<PauseSignal, ApprovalError> {
    if !matches!(ticket.state(), TicketState::Pending) {
        return Err(ApprovalError::NotPending);
    }
    if !is_valid_https_origin(verifier_origin) {
        return Err(ApprovalError::Invalid(
            "verifier_origin must be a strict https://<host>[:<port>] origin",
        ));
    }
    if let Some(group) = ticket.holds.values().find_map(|h| match &h.approvers {
        Approvers::SelfUser => None,
        Approvers::Group { group, .. } => Some(group.clone()),
    }) {
        return Ok(PauseSignal::GroupPending {
            jsonrpc_code: JSONRPC_REFUSAL,
            reason: Reason::ApprovalPendingGroup,
            ticket_id: ticket.ticket_id().clone(),
            approver_group: group,
            poll_after_ms: poll_after_ms.max(100),
        });
    }
    let approval_url = format!("{verifier_origin}/approve/{}", ticket.ticket_id().as_str());
    Ok(match surface {
        ProtocolSurface::Mcp2026_07_28 => PauseSignal::McpInputRequiredUrlElicitation {
            ticket_id: ticket.ticket_id().clone(),
            approval_url,
        },
        ProtocolSurface::Mcp2025_11_25 => PauseSignal::McpUrlElicitationError {
            jsonrpc_code: JSONRPC_URL_ELICITATION_REQUIRED,
            ticket_id: ticket.ticket_id().clone(),
            approval_url,
        },
        ProtocolSurface::LegacyMcpOrA2a => PauseSignal::RefusalWithLink {
            reason: Reason::ApprovalRequired,
            ticket_id: ticket.ticket_id().clone(),
            approval_url,
        },
    })
}
