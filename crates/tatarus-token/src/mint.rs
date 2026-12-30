//! One mint, from the first check to the token that leaves: the Token
//! Service's transaction around [`exchange`].
//!
//! [`exchange`] decides. [`mint`] does the rest, in a fixed order, through
//! [`MintPorts`], the Token Service's own stores:
//!
//! 1. Make the rules' first checks, which need nothing stored: the caller is
//!    registered, the parent has at least a second left, and the caller is
//!    the parent's audience. A caller that fails them causes no read.
//! 2. Where the call is under cumulative limits ([`Limit`]), read its
//!    dispatch intent from the Receipt WAL ([`Intent`]), once, and refuse the
//!    call unless the intent is durable and is for this call: the same tree,
//!    user, workload and target, a high-impact call whose deadline has not
//!    passed, and the digest of the very bytes the amount was read from
//!    ([`Spend::request`]). A call that fails causes no other read.
//! 3. Read the tree's record, with its version, and the parent's lineage
//!    record.
//! 4. Draw a fresh `jti` and apply the exchange rules to what was read.
//! 5. Where the call is under cumulative limits, read the running total each
//!    one keeps for the call, with its version, and refuse the call if it
//!    would take any of them over its ceiling.
//! 6. Sign the child's claims with the replica's working key. The token stays
//!    here.
//! 7. Commit, in one transaction: the tree's record with the call charged,
//!    on the condition that it is still at the version read; the child's
//!    lineage record under its `jti`, on the condition that no record is kept
//!    under that `jti`; and the call's reservation under each of its running
//!    totals, on the condition that each is still at the version read and
//!    that no reservation is kept for the call's operation. When another mint
//!    changed the tree's record or one of the totals first, the mint starts
//!    again from the read, at most [`MAX_ATTEMPTS`] times in all.
//! 8. Record the mint in the mint log, durably, with the operation, the
//!    amount and the request digest of what it reserved.
//! 9. Release the token.
//!
//! The token leaves only after the commit and the mint log, so a token that
//! exists has been charged to its tree, has reserved what it spends, and is
//! in the mint log. Two exchanges never spend one call, and two calls that
//! each fit under a limit alone and not together never both mint, through
//! one tree or several. The mint log records only mints that were charged: a
//! mint that lost the race to another is never in it. While a replica's certificate
//! does not cover its tokens, its mints stop with 503 (specification, *When
//! the key manager is unavailable*). The signature comes before the commit,
//! so those mints also charge no tree and leave no mint log entry. A mint log
//! that cannot record after the commit leaves the call charged and no token
//! released, which fails closed.
//!
//! # What the caller is told
//!
//! A refusal by the rules is [`MintError::Refused`], a decision, and so is a
//! call over a cumulative limit ([`MintError::OverLimit`], told
//! `budget_exhausted`). A store or a key that could not answer, or a record
//! that could not be written, is an outage answered with 503, never a
//! decision (`AGENTS.md`, invariant 1). Inputs that contradict each other or
//! what is stored are a decision that could not be computed, and the caller
//! is told `policy_error`: a signature refused for a reason that is not the
//! signer's, a call under a limit with no amount, an operation that has
//! already reserved, and a call under a limit with no durable dispatch intent
//! or with an intent for another call. A Receipt WAL that cannot answer is an
//! outage, never a missing intent.
//!
//! # Not in this module
//!
//! The stores themselves. The tree's record, the lineage records and the
//! running totals are the Token Service's database (PostgreSQL in the
//! specification); the mint log is the Receipt WAL's mint record, and the
//! dispatch intent its intent record, both of which `tatarus-wal` defines.
//! The reader of intents is not built: the WAL's replicas offer no read by
//! operation yet. What the reader hands over must be verified: the Token
//! Service takes an intent only as a statement the WAL's reader attested,
//! signed under a certified node audit key by a workload granted to write
//! intents.
//! The revocation list and the tree's taint are read
//! by the caller before [`mint`] and passed in [`MintInputs`]: reading them
//! inside the same transaction as the tree's record is not built. Releasing
//! a reservation when its call's outcome is recorded is the store's own
//! transaction, by [`Standing::after`](crate::Standing::after).

use std::fmt;

use tatarus_core::{
    BackendName, Jti, KeyId, OperationId, Reason, ReasonKind, Refusal, ResourceUri, Sha256Digest,
    SpiffeId, Stage, Subject, TaintView, Txn, UnixMillis,
};

use crate::exchange::admit;
use crate::limits::{Counter, Limit, MAX_LIMITS, Spend, TotalKey, TotalsRead};
use crate::{
    Caller, DelegationClaims, ExchangeContext, ExchangeError, ExchangeRequest, Lineage,
    SigningError, Target, TreeRecord, VerifiedToken, WorkingKey, exchange, sign,
};

/// The most times one mint reads, decides and tries to commit. Each attempt
/// after the first follows a commit that found the tree's record changed by
/// another exchange of the same tree. Three bounds the work one request can
/// cause under contention; a mint that loses every race is answered with 503
/// and the caller retries later.
pub const MAX_ATTEMPTS: u32 = 3;

/// The version of a stored record: a tree's record or a running total. The
/// store gives it with every read and changes it on every write; a commit
/// names the version it read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u64);

/// What the store keeps for one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// The tree's record.
    pub tree: TreeRecord,
    /// The version of the tree's record that was read.
    pub version: Version,
    /// The lineage record kept under the parent's `jti`.
    pub lineage: Lineage,
}

/// What a read found.
///
/// The store keeps a tree's record at least until the tree ends, and every
/// lineage record at least as long as its tree's. No token outlives its tree,
/// and [`mint`] reads only for a parent with at least a second left, so a
/// record that is not found was lost: [`mint`] answers it as an outage, never
/// as a refusal of a token the issuer signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// The tree's record and the parent's lineage record.
    Found(Snapshot),
    /// No record for the parent's tree.
    NoTree,
    /// The tree's record and no lineage record under the parent's `jti`.
    NoLineage,
}

/// What a commit asks the store to write: every record, or none.
#[derive(Debug, Clone, Copy)]
pub struct Commit<'a> {
    /// The tree the records are for.
    pub txn: &'a Txn,
    /// The version of the tree's record that the mint read. The store writes
    /// nothing if its record is at any other version.
    pub read: Version,
    /// The tree's record with this exchange charged to it.
    pub tree: &'a TreeRecord,
    /// The child's lineage record, kept under its own `jti`
    /// ([`Lineage::jti`]). The store writes nothing if it already keeps a
    /// record under that `jti`, so a record is never replaced. It keeps every
    /// token's record under that token's `jti`, a root token's included, so a
    /// `jti` it holds is one that a token of the platform carries.
    pub lineage: &'a Lineage,
    /// The call's reservation, where it is under cumulative limits.
    pub reserve: Option<Reserve<'a>>,
}

/// The reservation a commit makes for a call under cumulative limits.
#[derive(Debug, Clone, Copy)]
pub struct Reserve<'a> {
    /// The operation of the call's dispatch intent. The store writes nothing
    /// if it already keeps a reservation for this operation, so one
    /// operation reserves once.
    pub operation: &'a OperationId,
    /// What the call spends.
    pub amount: u64,
    /// When the mint made the reservation.
    pub at: UnixMillis,
    /// Each running total the reservation is under, with the version the mint
    /// read. The store adds the reservation under every one of them, standing
    /// [`Reserved`](crate::Standing::Reserved), and writes nothing if any of
    /// them is at another version.
    pub totals: &'a [(TotalKey, Version)],
}

/// What a commit did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Committed {
    /// Both records are stored.
    Stored,
    /// The tree's record is no longer at the version read. Nothing is
    /// stored.
    Conflict,
    /// A lineage record is already kept under the child's `jti`. Nothing is
    /// stored.
    JtiTaken,
    /// A reservation is already kept for the call's operation. Nothing is
    /// stored.
    OperationTaken,
}

/// One entry of the mint log, written before the token leaves.
///
/// It holds the claims and never the token: a token is a credential, and the
/// mint log is evidence that must not carry one.
#[derive(Debug, Clone, Copy)]
pub struct MintEntry<'a> {
    /// The child's claims, as signed.
    pub claims: &'a DelegationClaims,
    /// The working key that signed them.
    pub key_id: &'a KeyId,
    /// When the token was minted.
    pub at: UnixMillis,
    /// What the mint reserved, where the call is under cumulative limits.
    pub spend: Option<Spend<'a>>,
}

/// A call's dispatch intent, as the Token Service reads it from the Receipt
/// WAL: the fields the mint compares with the call it mints for.
///
/// The Engine writes the intent, signed with the node's audit key, before it
/// asks for the token (specification, *Dispatch and outcomes*). The Token
/// Service mints for a call under cumulative limits only against an intent
/// that is durable, so the call cannot be sent without one (`AGENTS.md`,
/// invariant 3), and whose request digest is that of the bytes it read the
/// amount from, so the intent, the mint log and the reservation describe one
/// request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// The operation the intent is for.
    pub operation: OperationId,
    /// The delegation tree the call belongs to.
    pub txn: Txn,
    /// The user the call is for.
    pub sub: Subject,
    /// The workload that makes the call.
    pub actor: SpiffeId,
    /// The target's resource URI.
    pub target: ResourceUri,
    /// The digest of the canonical request that will be sent.
    pub request: Sha256Digest,
    /// Whether the Engine wrote the call as high-impact.
    pub high_impact: bool,
    /// When the call must have ended.
    pub call_deadline: UnixMillis,
    /// The digest `H` of the approval the Engine wrote the call under, or
    /// `None` for a call written without one.
    pub approval: Option<Sha256Digest>,
}

/// What a call's dispatch intent says that the call being minted does not.
/// For the operator; the caller is told `policy_error` for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntentField {
    /// The intent is for another delegation tree.
    Txn,
    /// The intent is for another user.
    Sub,
    /// The intent is for a call by another workload.
    Actor,
    /// The intent is for a call to another target, or the mint has no
    /// target.
    Target,
    /// The intent is for another request: its digest is not that of the bytes
    /// the amount was read from.
    Request,
    /// The intent is not for a high-impact call, and only a high-impact call
    /// is under cumulative limits.
    HighImpact,
    /// The call's deadline has passed, so it may no longer be sent.
    Deadline,
    /// The intent and the mint disagree on the approval: the intent names one
    /// the Token Service did not verify, names none where the service verified
    /// one, or names another.
    Approval,
    /// The operation envelope the token would carry is for another operation
    /// than the one the spend reserves for, so the token would authorize a
    /// dispatch its reservation and its intent are not about.
    Operation,
}

/// A store, the mint log or the source of identifiers did not answer
/// usably: it could not be reached, missed its deadline, or gave an answer
/// that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a dependency of the mint did not answer")]
pub struct Unavailable;

/// The Token Service's dependencies for one mint.
///
/// [`mint`] calls them in the order of the module documentation. A method
/// that cannot answer returns [`Unavailable`]; it never answers with a value
/// in place of one it could not read.
pub trait MintPorts {
    /// Reads the dispatch intent written for `operation`, or `None` when the
    /// Receipt WAL holds none.
    ///
    /// Only an intent that is durable and verifies is one. The reader asks
    /// enough replicas that it sees every intent a quorum has acknowledged,
    /// so a durable intent is never read as missing. It leaves out an intent
    /// whose signature does not verify under a certified node audit key, and
    /// raises an alert for it. An operation has one intent: when two
    /// different ones are written for `operation`, the reader gives neither,
    /// and raises an alert, since the writer said two things about one call.
    ///
    /// # Errors
    /// [`Unavailable`] when the Receipt WAL cannot answer.
    fn read_intent(&mut self, operation: &OperationId) -> Result<Option<Intent>, Unavailable>;

    /// Reads the tree's record kept under `txn`, with its version, and the
    /// lineage record kept under `parent`.
    ///
    /// # Errors
    /// [`Unavailable`] when the store cannot answer.
    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable>;

    /// Reads the running totals kept under `keys`: one [`Total`](crate::Total) for each,
    /// with its key, its version and the reservations under it that may
    /// count. A key the store has never written reads as an empty total at
    /// the first version. The store may leave out a reservation made before
    /// `since`, and a released one.
    ///
    /// # Errors
    /// [`Unavailable`] when the store cannot answer.
    fn read_totals(
        &mut self,
        keys: &[TotalKey],
        since: UnixMillis,
    ) -> Result<TotalsRead, Unavailable>;

    /// A fresh, random `jti`.
    ///
    /// # Errors
    /// [`Unavailable`] when no random value can be drawn.
    fn fresh_jti(&mut self) -> Result<Jti, Unavailable>;

    /// Stores every record of `commit` in one transaction, or none.
    ///
    /// # Errors
    /// [`Unavailable`] when the store cannot answer. Whether anything was
    /// stored is then unknown, and the mint releases no token.
    fn commit(&mut self, commit: &Commit<'_>) -> Result<Committed, Unavailable>;

    /// Records the mint durably, before the token leaves.
    ///
    /// # Errors
    /// [`Unavailable`] when the record is not durable within its deadline.
    fn record(&mut self, entry: &MintEntry<'_>) -> Result<(), Unavailable>;
}

/// What the Token Service read before the mint, other than its own stores.
///
/// Every field means what the field of the same name means in
/// [`ExchangeContext`].
#[derive(Debug, Clone, Copy)]
pub struct MintInputs<'a> {
    /// The Token Service's own issuer URI.
    pub issuer: &'a ResourceUri,
    /// The verified caller.
    pub caller: &'a Caller,
    /// The SPIFFE ID the Registry holds for the parent token's `aud`.
    pub audience_identity: Option<&'a SpiffeId>,
    /// The Registry's record of the one resource the request names.
    pub target: Option<&'a Target>,
    /// The tree's authoritative taint record.
    pub taint: TaintView,
    /// Whether the revocation list names the tree, its user, the caller or
    /// the target.
    pub revoked: bool,
    /// The digest `H` of an approval the Token Service verified for itself for
    /// this call, or `None`; see [`ExchangeContext::approval`]. When the call is
    /// under cumulative limits, its dispatch intent must name the same.
    pub approval: Option<Sha256Digest>,
    /// The dispatch the service bound to an attested intent, if any.
    pub operation: Option<&'a crate::OperationEnvelope>,
    /// The cumulative limits the call is under, as the Token Service maps
    /// them from the Registry and policy. Empty for a call under none.
    pub limits: &'a [Limit],
    /// What the call spends. Required, and positive, when `limits` is not
    /// empty.
    pub spend: Option<Spend<'a>>,
}

/// A token that may leave: charged to its tree, reserved against its limits
/// and in the mint log.
#[derive(Clone, PartialEq, Eq)]
pub struct Issued {
    /// The signed token, for the caller and no one else.
    pub token: String,
    /// Its claims, as recorded in the mint log.
    pub claims: DelegationClaims,
    /// How many attempts the mint took, from one to [`MAX_ATTEMPTS`].
    pub attempts: u32,
}

impl fmt::Debug for Issued {
    // The token is a credential, so it never reaches a log through `{:?}`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("token", &"<redacted>")
            .field("claims", &self.claims)
            .field("attempts", &self.attempts)
            .finish()
    }
}

/// The step of the mint at which a dependency did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// [`MintPorts::read_intent`].
    Intent,
    /// [`MintPorts::read`].
    Read,
    /// [`MintPorts::read_totals`].
    Totals,
    /// [`MintPorts::fresh_jti`].
    Jti,
    /// [`MintPorts::commit`].
    Commit,
    /// [`MintPorts::record`].
    Record,
}

/// Why a mint released no token.
///
/// The variant is for the operator who reads the Token Service's own log. A
/// caller is told only [`MintError::reason`], through [`MintError::refusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MintError {
    /// The exchange rules refused the mint. A decision.
    #[error("the exchange rules refused the mint: {0}")]
    Refused(ExchangeError),
    /// The call would take a running total of this counter over its
    /// ceiling. A decision; the total falls as the window passes.
    ///
    /// No approval lifts it: a cumulative ceiling is a hard limit, and the
    /// approver has already answered by the time the mint finds the breach.
    /// A retry hint given to the caller is taken from the user's own total
    /// only. When the moment an agent's or the overall total fits again
    /// depends on other users' reservations, the hint is the limit's window,
    /// so that it tells the caller nothing about when others spent.
    #[error("the call would exceed a cumulative limit per {0:?}")]
    OverLimit(Counter),
    /// The call is under cumulative limits and cannot be reserved: it names
    /// no positive amount, or it is under more than [`MAX_LIMITS`] limits. A
    /// decision that could not be computed; nothing was read.
    #[error("the call cannot be reserved against its limits")]
    Unreservable,
    /// A reservation is already kept for the call's operation. A decision
    /// that could not be computed: one operation reserves once, and a new
    /// attempt at the call is a new operation.
    #[error("the operation has already reserved")]
    OperationReused,
    /// The call is under cumulative limits and no dispatch intent is durable
    /// for its operation. A decision that could not be computed: the call
    /// may not be sent, so nothing else was read.
    #[error("no dispatch intent is durable for the call's operation")]
    NoIntent,
    /// The call's dispatch intent is not for the call being minted. A
    /// decision that could not be computed; nothing else was read.
    #[error("the dispatch intent is not for this call: {0:?}")]
    IntentMismatch(IntentField),
    /// The store does not serve the running totals now. An outage.
    #[error("the running totals are not served")]
    TotalsNotServing,
    /// A dependency did not answer at this step. An outage.
    #[error("a dependency did not answer at {0:?}")]
    Unavailable(Step),
    /// The store holds no record of the parent's tree, which is live: the
    /// record was lost, and an operator must look at it. An outage.
    #[error("the tree's record is missing")]
    TreeMissing,
    /// The store holds the tree's record and no lineage record for the
    /// parent: the record was lost, and an operator must look at it. An
    /// outage, and never a new lineage, which would forget what the earlier
    /// tokens held.
    #[error("the parent's lineage record is missing")]
    LineageMissing,
    /// Every attempt found the tree's record changed since its read. An
    /// outage: the caller retries later.
    #[error("the tree's record changed on every attempt")]
    Contended,
    /// The store already keeps a lineage record under the `jti` drawn for the
    /// child. Nothing was replaced. An outage that an operator must look at:
    /// the source of identifiers repeated itself.
    #[error("a lineage record is already kept under the child's jti")]
    JtiTaken,
    /// The working key could not sign: its certificate does not cover the
    /// token, or the signer failed. An outage; nothing was charged.
    #[error("the working key could not sign: {0}")]
    KeyUnavailable(SigningError),
    /// The claims the rules allowed could not be signed for another reason,
    /// so the rules and the signer disagree. A decision that could not be
    /// computed; nothing was charged.
    #[error("the allowed claims could not be signed: {0}")]
    Unsignable(SigningError),
}

impl MintError {
    /// The reason a caller is given, from the platform's fixed list.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::Refused(error) => error.reason(),
            Self::OverLimit(_) => Reason::BudgetExhausted,
            Self::Unavailable(Step::Intent | Step::Read | Step::Totals | Step::Jti)
            | Self::TotalsNotServing
            | Self::TreeMissing
            | Self::LineageMissing
            | Self::KeyUnavailable(_) => Reason::DependencyUnavailable,
            Self::Unavailable(Step::Commit | Step::Record) | Self::Contended | Self::JtiTaken => {
                Reason::RecordUnavailable
            }
            Self::Unreservable
            | Self::OperationReused
            | Self::NoIntent
            | Self::IntentMismatch(_)
            | Self::Unsignable(_) => Reason::PolicyError,
        }
    }

    /// Whether a dependency of the Token Service failed, so the caller may
    /// try the same request again later. `false` for every decision.
    #[must_use]
    pub fn is_outage(self) -> bool {
        self.reason().kind() == ReasonKind::Outage
    }

    /// The refusal the Token Service returns at `stage`: the reason, and
    /// nothing else.
    #[must_use]
    pub fn refusal(self, stage: Stage) -> Refusal {
        Refusal::new(self.reason(), stage)
    }
}

/// Mints one child token of `parent`, as the module documentation describes,
/// and returns it once it may leave.
///
/// `parent` is verified against the Token Service's own keys. `now` is the
/// Token Service's authenticated time; it is the time of every attempt, of
/// the reservation and of the mint log's entry.
///
/// # Errors
/// [`MintError`]: the refusal, or the first dependency that could not answer.
/// No token leaves with an error. A refusal, a read that failed, a key that
/// could not sign and a conflict on every attempt have charged and reserved
/// nothing. A commit that could not answer may have stored every record, and
/// a mint log that could not record follows a commit that did: either leaves
/// the call charged to the tree, its spend reserved and no token released.
/// The reservation then counts until the call's dispatch intent is closed as
/// not sent.
pub fn mint<P: MintPorts + ?Sized>(
    parent: &VerifiedToken,
    request: &ExchangeRequest,
    inputs: &MintInputs<'_>,
    key: &WorkingKey<'_>,
    ports: &mut P,
    now: UnixMillis,
) -> Result<Issued, MintError> {
    let claims = parent.claims();
    let agent =
        admit(claims, inputs.caller, inputs.audience_identity, now).map_err(MintError::Refused)?;
    let plan = Plan::new(inputs, &claims.sub, agent, now)?;
    // The intent does not change once durable, so one read serves every
    // attempt.
    if let Some(plan) = &plan {
        plan.bind(claims, inputs, ports, now)?;
    }
    for attempt in 1..=MAX_ATTEMPTS {
        let snapshot = match ports
            .read(&claims.txn, &claims.jti)
            .map_err(|Unavailable| MintError::Unavailable(Step::Read))?
        {
            Stored::Found(snapshot) => snapshot,
            Stored::NoTree => return Err(MintError::TreeMissing),
            Stored::NoLineage => return Err(MintError::LineageMissing),
        };
        let jti = ports
            .fresh_jti()
            .map_err(|Unavailable| MintError::Unavailable(Step::Jti))?;
        let ctx = ExchangeContext {
            issuer: inputs.issuer,
            jti: &jti,
            caller: inputs.caller,
            audience_identity: inputs.audience_identity,
            target: inputs.target,
            tree: &snapshot.tree,
            lineage: &snapshot.lineage,
            taint: inputs.taint,
            revoked: inputs.revoked,
            approval: inputs.approval,
            operation: inputs.operation,
        };
        let minted = exchange(parent, request, &ctx, now).map_err(MintError::Refused)?;
        // Fail closed before signing or committing if the final child ever
        // disagrees with the verified parent or destination's policy.
        if inputs
            .target
            .is_none_or(|target| target.check_child_bounds(claims, &minted.claims).is_err())
        {
            return Err(MintError::Unsignable(SigningError::OutOfBounds));
        }
        let totals = match &plan {
            Some(plan) => plan.check(inputs.limits, ports, now)?,
            None => Vec::new(),
        };
        let token = sign(&minted.claims, inputs.issuer, key).map_err(|error| {
            if error.is_dependency_failure() {
                MintError::KeyUnavailable(error)
            } else {
                MintError::Unsignable(error)
            }
        })?;
        let commit = Commit {
            txn: &claims.txn,
            read: snapshot.version,
            tree: &minted.tree,
            lineage: &minted.lineage,
            reserve: plan.as_ref().map(|plan| Reserve {
                operation: plan.spend.operation,
                amount: plan.spend.amount,
                at: now,
                totals: &totals,
            }),
        };
        match ports
            .commit(&commit)
            .map_err(|Unavailable| MintError::Unavailable(Step::Commit))?
        {
            Committed::Stored => {}
            // Another mint changed the tree's record or one of the running
            // totals first. The token signed here is dropped unreleased, and
            // the next attempt decides again on what that mint left.
            Committed::Conflict => continue,
            Committed::JtiTaken => return Err(MintError::JtiTaken),
            Committed::OperationTaken => return Err(MintError::OperationReused),
        }
        let entry = MintEntry {
            claims: &minted.claims,
            key_id: key.key_id(),
            at: now,
            spend: plan.as_ref().map(|plan| plan.spend),
        };
        ports
            .record(&entry)
            .map_err(|Unavailable| MintError::Unavailable(Step::Record))?;
        return Ok(Issued {
            token,
            claims: minted.claims,
            attempts: attempt,
        });
    }
    Err(MintError::Contended)
}

/// What a call under cumulative limits reserves: its spend, and the running
/// totals its limits keep for it, each once.
struct Plan<'a> {
    spend: Spend<'a>,
    keys: Vec<TotalKey>,
    user: &'a Subject,
    agent: &'a BackendName,
    /// The earliest time from which a reservation can still count under one
    /// of the limits.
    since: UnixMillis,
}

impl<'a> Plan<'a> {
    /// The plan for a call by `agent` for `user`, or `None` for a call under
    /// no limit. Needs nothing stored, so a call that cannot be reserved
    /// causes no read.
    fn new(
        inputs: &MintInputs<'a>,
        user: &'a Subject,
        agent: &'a BackendName,
        now: UnixMillis,
    ) -> Result<Option<Self>, MintError> {
        if inputs.limits.is_empty() {
            return Ok(None);
        }
        if inputs.limits.len() > MAX_LIMITS {
            return Err(MintError::Unreservable);
        }
        // An amount that could not be read must never pass as nothing.
        let Some(spend) = inputs.spend.filter(|spend| spend.amount > 0) else {
            return Err(MintError::Unreservable);
        };
        let mut keys: Vec<TotalKey> = Vec::with_capacity(inputs.limits.len());
        for limit in inputs.limits {
            let key = limit.key(user, agent);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        let longest = inputs
            .limits
            .iter()
            .map(Limit::window)
            .max()
            .unwrap_or_default();
        Ok(Some(Self {
            spend,
            keys,
            user,
            agent,
            since: now.minus(longest),
        }))
    }

    /// Reads the call's dispatch intent and checks that it is durable and is
    /// for this call, as the module documentation says. A call that fails
    /// causes no other read.
    fn bind<P: MintPorts + ?Sized>(
        &self,
        claims: &DelegationClaims,
        inputs: &MintInputs<'_>,
        ports: &mut P,
        now: UnixMillis,
    ) -> Result<(), MintError> {
        let intent = ports
            .read_intent(self.spend.operation)
            .map_err(|Unavailable| MintError::Unavailable(Step::Intent))?
            .ok_or(MintError::NoIntent)?;
        // An answer for another operation is not an answer, so it is an
        // outage, never a decision about this call.
        if intent.operation != *self.spend.operation {
            return Err(MintError::Unavailable(Step::Intent));
        }
        let holds = [
            (intent.txn == claims.txn, IntentField::Txn),
            (intent.sub == claims.sub, IntentField::Sub),
            (intent.actor == inputs.caller.spiffe_id, IntentField::Actor),
            (
                inputs
                    .target
                    .is_some_and(|target| target.resource == intent.target),
                IntentField::Target,
            ),
            (intent.request == self.spend.request, IntentField::Request),
            // The envelope the token carries is checked against the same
            // intent, so a service that bound a token to one dispatch cannot
            // reserve for another by mistake: the token's operation is the
            // spend's, and its request digest is the intent's.
            (
                inputs
                    .operation
                    .is_none_or(|envelope| envelope.operation_id == *self.spend.operation),
                IntentField::Operation,
            ),
            (
                inputs
                    .operation
                    .is_none_or(|envelope| envelope.request_digest == intent.request),
                IntentField::Request,
            ),
            (intent.high_impact, IntentField::HighImpact),
            (now < intent.call_deadline, IntentField::Deadline),
            (intent.approval == inputs.approval, IntentField::Approval),
        ];
        match holds.into_iter().find(|(holds, _)| !holds) {
            Some((_, field)) => Err(MintError::IntentMismatch(field)),
            None => Ok(()),
        }
    }

    /// Reads the running totals and checks that the spend fits under every
    /// limit. Gives each total's key, once, with the version read, for the
    /// commit.
    fn check<P: MintPorts + ?Sized>(
        &self,
        limits: &[Limit],
        ports: &mut P,
        now: UnixMillis,
    ) -> Result<Vec<(TotalKey, Version)>, MintError> {
        let totals = match ports
            .read_totals(&self.keys, self.since)
            .map_err(|Unavailable| MintError::Unavailable(Step::Totals))?
        {
            TotalsRead::Serving(totals) => totals,
            TotalsRead::NotServing => return Err(MintError::TotalsNotServing),
        };
        // An answer must hold exactly one total for each key asked for, and
        // nothing else: a total matched to the wrong limit could let a call
        // through. The keys are distinct and every one is looked up below, so
        // as many totals as keys, each key found, means each is there once.
        if totals.len() != self.keys.len() {
            return Err(MintError::Unavailable(Step::Totals));
        }
        let find = |key: &TotalKey| {
            totals
                .iter()
                .find(|total| total.key == *key)
                .ok_or(MintError::Unavailable(Step::Totals))
        };
        // The whole answer is checked before any limit decides, so an answer
        // that is not one is always an outage, never a decision.
        let read = self
            .keys
            .iter()
            .map(|key| Ok((key.clone(), find(key)?.version)))
            .collect::<Result<Vec<_>, MintError>>()?;
        for limit in limits {
            let total = find(&limit.key(self.user, self.agent))?;
            if !limit.admits(total, self.spend.amount, now) {
                return Err(MintError::OverLimit(limit.counter()));
            }
        }
        Ok(read)
    }
}
