//! Approval tickets (spec: *Human approval*, flow steps 3 to 9, "Clocks",
//! "Who may approve", "Trust measures").
//!
//! ```text
//!            record_approval (all rules)        redeem (once, at mint)
//!  Pending ───────────────────────────► Approved ──────────────────► Redeemed
//!     │  deny                              │  digest/preview changed
//!     ├──────► Denied                      ├──────────────────────► Voided
//!     │  clock runs out                    │  clock runs out
//!     └──────► Expired ◄───────────────────┘
//! ```
//!
//! Invariants:
//! * Every holding rule collects its own approvals from its own approvers;
//!   one rule's approval never satisfies another.
//! * An approval counts only from a human, eligible for that rule, active and
//!   still in the group when it is recorded *and* when the ticket is redeemed.
//! * Each WebAuthn challenge is used at most once and only within 5 minutes
//!   of the page load that requested it.
//! * A ticket is redeemed at most once, and only for the same `H` and the
//!   same preview digest it was approved for; anything else voids it.
//! * The ticket stores the whole [`ApprovalSubject`], so the Token Service
//!   recomputes `H` at the mint from its own record and the dispatch intent
//!   ([`Ticket::redeem_at_mint`]). It never takes another component's `H`
//!   as proof (spec: *What the approver signs*; Delegation rule 11).

use std::collections::HashMap;

use tatarus_crypto::{Sha256Digest, constant_time_eq, random_array};

use crate::ApprovalError;
use crate::code::EntryCodeKey;
use crate::digest::{ApprovalSubject, shape_digest};

/// Ticket lifetime with one approver.
pub const SINGLE_APPROVER_TTL_MS: u64 = 15 * 60 * 1000;
/// Ticket lifetime when a second approver is needed.
pub const TWO_APPROVER_TTL_MS: u64 = 30 * 60 * 1000;
/// Longest lifetime an asynchronous route may declare.
pub const MAX_ASYNC_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// A challenge must be used within this long after the page load.
pub const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;

/// High-impact action classes (spec: *Authorization and policy*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionClass {
    /// Code execution.
    CodeExecution,
    /// Moving money.
    FinancialTransaction,
    /// Production filesystem.
    ProductionFilesystem,
    /// Production database.
    ProductionDatabase,
    /// Sending data outside.
    ExternalSink,
    /// Internal record (not high-impact).
    InternalRecord,
}

/// Who may approve one holding rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverSpec {
    /// The `sub` user, for their own data.
    SubUser,
    /// Members of a policy-named group; `required` distinct people (1 or 2).
    Group {
        /// Group name as the IdP reports it.
        group: String,
        /// Distinct approvers required.
        required: u8,
    },
}

/// A rule that held the call, with its approvers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldingRule {
    /// Rule id (team-qualified).
    pub id: String,
    /// Who must approve it.
    pub approvers: ApproverSpec,
}

impl HoldingRule {
    fn required(&self) -> usize {
        match &self.approvers {
            ApproverSpec::SubUser => 1,
            ApproverSpec::Group { required, .. } => usize::from(*required),
        }
    }
}

/// What the Token Service registers when policy holds a call.
#[derive(Debug, Clone, PartialEq)]
pub struct TicketSpec {
    /// Ticket id (`approval_ticket_id`).
    pub ticket_id: String,
    /// The request exactly as it will be sent, with the ticket's nonce,
    /// expiry and preview digest. `H` is its digest. The user the tree acts
    /// for is its `sub`. Its `holding_rules` must name the same rules as
    /// [`Self::holding_rules`], and its `ticket_expires_at_ms` caps the
    /// ticket's life.
    pub subject: ApprovalSubject,
    /// Tenant.
    pub tenant: String,
    /// Owners of every agent in the actor chain, including linked roots'
    /// chains (from txn records and the mint log). They may not approve as
    /// group approvers.
    pub chain_owners: Vec<String>,
    /// Action classes of the tool (several mean every safeguard applies).
    pub action_classes: Vec<ActionClass>,
    /// Whether the call is destructive.
    pub destructive: bool,
    /// Every rule that held the call.
    pub holding_rules: Vec<HoldingRule>,
    /// When the ticket was registered (Unix ms).
    pub created_at_ms: u64,
    /// Lifetime declared by an asynchronous route (capped at 24 h).
    pub async_ttl_ms: Option<u64>,
}

/// Kind of principal behind an assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalKind {
    /// A person, signed in with a phishing-resistant method.
    Human,
    /// A workload. Never an approver.
    Workload,
}

/// The result of a WebAuthn ceremony that the Token Service has verified:
/// signature against the approver's Registry-recorded public key, user
/// verification, origin and RP ID of the Approval Verifier, and a challenge
/// derived from fresh randomness and `H`.
///
/// Only [`crate::webauthn::verify_assertion`] builds one, because the ticket
/// trusts what this value states. Code outside this crate cannot write one
/// by hand:
///
/// ```compile_fail,E0451
/// use tatarus_approval::{PrincipalKind, VerifiedAssertion};
///
/// let forged = VerifiedAssertion {
///     challenge_id: [0; 32],
///     h: tatarus_crypto::sha256(b"request B"),
///     approver: "usr_cfo".to_owned(),
///     approver_kind: PrincipalKind::Human,
///     rule_id: "fin::over-limit".to_owned(),
///     entry_code: None,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub(crate) challenge_id: [u8; 32],
    pub(crate) h: Sha256Digest,
    pub(crate) approver: String,
    pub(crate) approver_kind: PrincipalKind,
    pub(crate) rule_id: String,
    pub(crate) entry_code: Option<String>,
}

impl VerifiedAssertion {
    /// The challenge the assertion answered.
    #[must_use]
    pub fn challenge_id(&self) -> &[u8; 32] {
        &self.challenge_id
    }

    /// The `H` the challenge was derived from.
    #[must_use]
    pub fn h(&self) -> &Sha256Digest {
        &self.h
    }

    /// Approver identity (opaque IdP subject), from the Registry's record.
    #[must_use]
    pub fn approver(&self) -> &str {
        &self.approver
    }

    /// Human or workload, from the Registry's record.
    #[must_use]
    pub fn approver_kind(&self) -> PrincipalKind {
        self.approver_kind
    }

    /// The holding rule this approval is for.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    /// Entry code the approver typed, if any.
    #[must_use]
    pub fn entry_code(&self) -> Option<&str> {
        self.entry_code.as_deref()
    }
}

/// The approver's standing at the IdP right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverStanding {
    /// Not deactivated and not revoked.
    pub active: bool,
    /// Groups the IdP currently reports.
    pub groups: Vec<String>,
}

/// Why a ticket was voided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoidReason {
    /// The preview re-run at dispatch differs from the approved one.
    PreviewChanged,
    /// The request recomputed at mint has a different `H`.
    DigestMismatch,
    /// A revocation reached the tree, user, tool or approver.
    Revoked,
}

/// The call the Token Service is about to mint for, as the dispatch intent
/// and the verified parent token state it. [`Ticket::redeem_at_mint`]
/// rebuilds the subject from these values and the ticket's own record, so
/// any field that differs from what the approvers signed changes `H`.
#[derive(Debug, Clone, Copy)]
pub struct MintRequest<'a> {
    /// The `H` the enforcement point recomputed. Compared, never trusted.
    pub presented_h: &'a Sha256Digest,
    /// Tool name, from the dispatch intent.
    pub tool_name: &'a str,
    /// Pinned definition digest, from the dispatch intent.
    pub tool_pin: &'a Sha256Digest,
    /// Digest of the arguments without `idempotencyKey`, from the dispatch
    /// intent (see [`shape_digest`]).
    pub shape_digest: &'a Sha256Digest,
    /// Idempotency key, from the dispatch intent.
    pub idempotency_key: Option<&'a str>,
    /// Target audience, from the dispatch intent.
    pub target: &'a str,
    /// User, from the verified parent token.
    pub sub: &'a str,
    /// Actor chain, outermost first, from the verified parent token.
    pub actor_chain: &'a [String],
    /// Delegation tree, from the dispatch intent.
    pub txn: &'a str,
    /// Policy bundle version, from the dispatch intent.
    pub policy_bundle_version: &'a str,
}

/// Ticket state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketState {
    /// Waiting for approvals.
    Pending,
    /// Every holding rule approved; redeemable once.
    Approved,
    /// Used at mint. Final.
    Redeemed,
    /// Clock ran out. Final; the call is denied.
    Expired,
    /// Voided. Final; the call is denied.
    Voided(VoidReason),
    /// An approver denied. Final.
    Denied,
}

/// Progress after recording an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalProgress {
    /// Rules still waiting for approvals.
    pub remaining_rules: Vec<String>,
    /// Whether the ticket is now approved.
    pub approved: bool,
}

/// What the Token Service needs at mint, and the receipt records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption {
    /// `H` the token will carry.
    pub h: Sha256Digest,
    /// (rule id, approver) for every counted approval.
    pub approvals: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
struct Challenge {
    issued_at_ms: u64,
    used: bool,
}

/// One approval ticket.
#[derive(Debug, Clone)]
pub struct Ticket {
    spec: TicketSpec,
    h: Sha256Digest,
    state: TicketState,
    expires_at_ms: u64,
    challenges: HashMap<[u8; 32], Challenge>,
    approvals: Vec<(String, String)>,
}

impl Ticket {
    /// Registers a ticket.
    ///
    /// # Errors
    /// [`ApprovalError::Invalid`] for no holding rules, duplicate rule ids,
    /// a group rule requiring other than 1 or 2 approvers, holding rules
    /// that differ from the subject's, an invalid subject, or a subject
    /// expiry that is not after the ticket's creation.
    pub fn new(spec: TicketSpec) -> Result<Self, ApprovalError> {
        if spec.holding_rules.is_empty() {
            return Err(ApprovalError::Invalid("a ticket needs a holding rule"));
        }
        let mut ids: Vec<&str> = spec.holding_rules.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != spec.holding_rules.len() {
            return Err(ApprovalError::Invalid("duplicate holding rule id"));
        }
        if spec
            .holding_rules
            .iter()
            .any(|r| matches!(&r.approvers, ApproverSpec::Group { required, group } if !(1..=2).contains(required) || group.is_empty()))
        {
            return Err(ApprovalError::Invalid("group rules need 1 or 2 approvers"));
        }
        // The rules people are asked to approve are the rules `H` names.
        let mut named: Vec<&str> = spec
            .subject
            .holding_rules
            .iter()
            .map(String::as_str)
            .collect();
        named.sort_unstable();
        named.dedup();
        if named != ids {
            return Err(ApprovalError::Invalid(
                "holding rules differ from the approved subject",
            ));
        }
        let h = spec.subject.digest()?;
        if spec.subject.ticket_expires_at_ms <= spec.created_at_ms {
            return Err(ApprovalError::Invalid(
                "ticket expiry is not after its creation",
            ));
        }
        let total: usize = spec.holding_rules.iter().map(HoldingRule::required).sum();
        let ttl = match spec.async_ttl_ms {
            Some(ttl) => ttl.min(MAX_ASYNC_TTL_MS),
            None if total >= 2 => TWO_APPROVER_TTL_MS,
            None => SINGLE_APPROVER_TTL_MS,
        };
        // The ticket lives no longer than the floor allows, and no longer
        // than the expiry the approvers sign inside `H`.
        let expires_at_ms = spec
            .created_at_ms
            .saturating_add(ttl)
            .min(spec.subject.ticket_expires_at_ms);
        Ok(Self {
            expires_at_ms,
            h,
            spec,
            state: TicketState::Pending,
            challenges: HashMap::new(),
            approvals: Vec::new(),
        })
    }

    /// The registered spec.
    #[must_use]
    pub fn spec(&self) -> &TicketSpec {
        &self.spec
    }

    /// `H`, the digest of the stored subject.
    #[must_use]
    pub fn h(&self) -> Sha256Digest {
        self.h
    }

    /// When the ticket expires (Unix ms).
    #[must_use]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Whether the floor's entry mode applies: every financial transaction,
    /// every destructive call, and any call needing a second approver.
    #[must_use]
    pub fn requires_entry_mode(&self) -> bool {
        let total: usize = self
            .spec
            .holding_rules
            .iter()
            .map(HoldingRule::required)
            .sum();
        self.spec.destructive
            || total >= 2
            || self
                .spec
                .action_classes
                .contains(&ActionClass::FinancialTransaction)
    }

    /// State at `now_ms` (expiry applied).
    #[must_use]
    pub fn state(&self, now_ms: u64) -> TicketState {
        match self.state {
            TicketState::Pending | TicketState::Approved if now_ms >= self.expires_at_ms => {
                TicketState::Expired
            }
            s => s,
        }
    }

    fn refresh(&mut self, now_ms: u64) -> TicketState {
        self.state = self.state(now_ms);
        self.state
    }

    /// Issues a fresh WebAuthn challenge id when the signing page loads.
    ///
    /// # Errors
    /// [`ApprovalError::NotPending`] / [`ApprovalError::Expired`], or
    /// [`ApprovalError::Crypto`] if randomness fails.
    pub fn issue_challenge(&mut self, now_ms: u64) -> Result<[u8; 32], ApprovalError> {
        match self.refresh(now_ms) {
            TicketState::Pending => {}
            TicketState::Expired => return Err(ApprovalError::Expired),
            _ => return Err(ApprovalError::NotPending),
        }
        let id = random_array::<32>().map_err(|_| ApprovalError::Crypto)?;
        self.challenges.insert(
            id,
            Challenge {
                issued_at_ms: now_ms,
                used: false,
            },
        );
        Ok(id)
    }

    fn rule_satisfied(&self, rule: &HoldingRule) -> bool {
        self.approvals.iter().filter(|(r, _)| *r == rule.id).count() >= rule.required()
    }

    fn remaining(&self) -> Vec<String> {
        self.spec
            .holding_rules
            .iter()
            .filter(|r| !self.rule_satisfied(r))
            .map(|r| r.id.clone())
            .collect()
    }

    /// Records one verified approval for one rule.
    ///
    /// The challenge is consumed as soon as it is presented with the right
    /// `H`, even if a later check fails, so it cannot be retried.
    ///
    /// # Errors
    /// [`ApprovalError`] naming the failed check; the ticket keeps its state.
    pub fn record_approval(
        &mut self,
        assertion: &VerifiedAssertion,
        standing: &ApproverStanding,
        code_key: &EntryCodeKey,
        now_ms: u64,
    ) -> Result<ApprovalProgress, ApprovalError> {
        match self.refresh(now_ms) {
            TicketState::Pending => {}
            TicketState::Expired => return Err(ApprovalError::Expired),
            _ => return Err(ApprovalError::NotPending),
        }
        if assertion.h != self.h {
            return Err(ApprovalError::DigestMismatch);
        }
        let challenge = self
            .challenges
            .get_mut(&assertion.challenge_id)
            .ok_or(ApprovalError::ChallengeInvalid)?;
        let fresh = now_ms.saturating_sub(challenge.issued_at_ms) <= CHALLENGE_TTL_MS
            && now_ms >= challenge.issued_at_ms;
        if challenge.used || !fresh {
            return Err(ApprovalError::ChallengeInvalid);
        }
        challenge.used = true;

        if assertion.approver_kind != PrincipalKind::Human {
            return Err(ApprovalError::NotEligible("a workload never approves"));
        }
        if !standing.active {
            return Err(ApprovalError::NotEligible(
                "approver is revoked or deactivated",
            ));
        }
        let rule = self
            .spec
            .holding_rules
            .iter()
            .find(|r| r.id == assertion.rule_id)
            .ok_or(ApprovalError::NotEligible(
                "not a holding rule of this ticket",
            ))?;
        if self.rule_satisfied(rule) {
            return Err(ApprovalError::NotEligible("rule already approved"));
        }
        if self
            .approvals
            .iter()
            .any(|(r, a)| *r == rule.id && *a == assertion.approver)
        {
            return Err(ApprovalError::NotEligible(
                "same person cannot approve a rule twice",
            ));
        }
        match &rule.approvers {
            ApproverSpec::SubUser => {
                if assertion.approver != self.spec.subject.sub {
                    return Err(ApprovalError::NotEligible(
                        "rule is approved by the user only",
                    ));
                }
            }
            ApproverSpec::Group { group, .. } => {
                if !standing.groups.contains(group) {
                    return Err(ApprovalError::NotEligible("approver is not in the group"));
                }
                if assertion.approver == self.spec.subject.sub {
                    return Err(ApprovalError::NotEligible(
                        "the requesting user cannot be a group approver",
                    ));
                }
                if self.spec.chain_owners.contains(&assertion.approver) {
                    return Err(ApprovalError::NotEligible(
                        "an owner of an agent in the chain cannot approve",
                    ));
                }
            }
        }
        if self.requires_entry_mode() {
            let typed = assertion
                .entry_code
                .as_deref()
                .ok_or(ApprovalError::EntryCode)?;
            if !code_key.verify(&self.h, typed) {
                return Err(ApprovalError::EntryCode);
            }
        }
        let rule_id = rule.id.clone();
        self.approvals.push((rule_id, assertion.approver.clone()));
        let remaining_rules = self.remaining();
        let approved = remaining_rules.is_empty();
        if approved {
            self.state = TicketState::Approved;
        }
        Ok(ApprovalProgress {
            remaining_rules,
            approved,
        })
    }

    /// An eligible approver denied the request.
    pub fn deny(&mut self, now_ms: u64) {
        if matches!(
            self.refresh(now_ms),
            TicketState::Pending | TicketState::Approved
        ) {
            self.state = TicketState::Denied;
        }
    }

    /// Voids the ticket (revocation, or a change detected elsewhere).
    pub fn void(&mut self, reason: VoidReason, now_ms: u64) {
        if matches!(
            self.refresh(now_ms),
            TicketState::Pending | TicketState::Approved
        ) {
            self.state = TicketState::Voided(reason);
        }
    }

    /// Redeems the approval at mint: once, for the same `H` and preview.
    ///
    /// `still_valid(approver)` must answer from the IdP and revocation list
    /// now; an approval by someone revoked or removed from the group since
    /// no longer counts.
    ///
    /// # Errors
    /// [`ApprovalError::AlreadyUsed`] on a second redemption,
    /// [`ApprovalError::Voided`] if `H` or the preview changed (the ticket is
    /// voided), [`ApprovalError::ApprovalWithdrawn`] if an approval stopped
    /// counting (back to pending), or the state errors.
    pub fn redeem(
        &mut self,
        recomputed_h: &Sha256Digest,
        preview_now: Option<&Sha256Digest>,
        still_valid: impl Fn(&str) -> bool,
        now_ms: u64,
    ) -> Result<Redemption, ApprovalError> {
        self.redeemable(now_ms)?;
        if !constant_time_eq(&recomputed_h.0, &self.h.0) {
            self.state = TicketState::Voided(VoidReason::DigestMismatch);
            return Err(ApprovalError::Voided);
        }
        self.finish_redemption(preview_now, still_valid)
    }

    /// Redeems the approval at the mint (Delegation rule 11), recomputing
    /// `H` from this ticket's stored subject and the call about to be
    /// minted for. The arguments are bound through the intent's shape
    /// digest, and every other field of `H` comes from `request`. The
    /// presented `H` must also match. Call it inside the mint transaction,
    /// so that the ticket store's `Redeemed` state is what makes the
    /// approval single use across every node.
    ///
    /// `still_valid` is as for [`Self::redeem`].
    ///
    /// # Errors
    /// [`ApprovalError::Voided`] when anything differs from what was approved
    /// (the ticket is voided), otherwise as [`Self::redeem`].
    pub fn redeem_at_mint(
        &mut self,
        request: &MintRequest<'_>,
        preview_now: Option<&Sha256Digest>,
        still_valid: impl Fn(&str) -> bool,
        now_ms: u64,
    ) -> Result<Redemption, ApprovalError> {
        self.redeemable(now_ms)?;
        let stored = &self.spec.subject;
        let rebuilt = ApprovalSubject {
            tool_name: request.tool_name.to_owned(),
            tool_pin: *request.tool_pin,
            arguments: stored.arguments.clone(),
            idempotency_key: request.idempotency_key.map(str::to_owned),
            target: request.target.to_owned(),
            sub: request.sub.to_owned(),
            actor_chain: request.actor_chain.to_vec(),
            txn: request.txn.to_owned(),
            policy_bundle_version: request.policy_bundle_version.to_owned(),
            holding_rules: stored.holding_rules.clone(),
            ticket_nonce: stored.ticket_nonce,
            ticket_expires_at_ms: stored.ticket_expires_at_ms,
            preview_digest: stored.preview_digest,
        };
        let same = |a: &Sha256Digest, b: &Sha256Digest| constant_time_eq(&a.0, &b.0);
        let bound = matches!(shape_digest(&stored.arguments), Ok(s) if same(&s, request.shape_digest))
            && matches!(rebuilt.digest(), Ok(h) if same(&h, &self.h))
            && same(request.presented_h, &self.h);
        if !bound {
            self.state = TicketState::Voided(VoidReason::DigestMismatch);
            return Err(ApprovalError::Voided);
        }
        self.finish_redemption(preview_now, still_valid)
    }

    fn redeemable(&mut self, now_ms: u64) -> Result<(), ApprovalError> {
        match self.refresh(now_ms) {
            TicketState::Approved => Ok(()),
            TicketState::Redeemed => Err(ApprovalError::AlreadyUsed),
            TicketState::Expired => Err(ApprovalError::Expired),
            TicketState::Voided(_) | TicketState::Denied => Err(ApprovalError::Voided),
            TicketState::Pending => Err(ApprovalError::NotApproved),
        }
    }

    fn finish_redemption(
        &mut self,
        preview_now: Option<&Sha256Digest>,
        still_valid: impl Fn(&str) -> bool,
    ) -> Result<Redemption, ApprovalError> {
        if let Some(approved_preview) = &self.spec.subject.preview_digest {
            if preview_now != Some(approved_preview) {
                self.state = TicketState::Voided(VoidReason::PreviewChanged);
                return Err(ApprovalError::Voided);
            }
        }
        self.approvals.retain(|(_, approver)| still_valid(approver));
        if !self.remaining().is_empty() {
            self.state = TicketState::Pending;
            return Err(ApprovalError::ApprovalWithdrawn);
        }
        self.state = TicketState::Redeemed;
        Ok(Redemption {
            h: self.h,
            approvals: self.approvals.clone(),
        })
    }
}
