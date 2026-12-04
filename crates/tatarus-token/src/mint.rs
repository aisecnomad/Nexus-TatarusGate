//! One mint, from the first check to the token that leaves: the Token
//! Service's transaction around [`exchange`].
//!
//! [`exchange`] decides. [`mint`] does the rest, in a fixed order, through
//! [`MintPorts`], the Token Service's own stores:
//!
//! 1. Make the rules' first checks, which need nothing stored: the caller is
//!    registered, the parent has not expired, and the caller is the parent's
//!    audience. A caller that fails them causes no read.
//! 2. Read the tree's record, with its version, and the parent's lineage
//!    record.
//! 3. Draw a fresh `jti` and apply the exchange rules to what was read.
//! 4. Sign the child's claims with the replica's working key. The token stays
//!    here.
//! 5. Commit, in one transaction: the tree's record with the call charged,
//!    on the condition that it is still at the version read, and the child's
//!    lineage record under its `jti`, on the condition that no record is kept
//!    under that `jti`. When another exchange of the same tree committed
//!    first, the mint starts again from the read, at most [`MAX_ATTEMPTS`]
//!    times in all.
//! 6. Record the mint in the mint log, durably.
//! 7. Release the token.
//!
//! The token leaves only after both writes, so a token that exists has been
//! charged to its tree and is in the mint log, and two exchanges never spend
//! one call. The mint log records only mints that were charged: a mint that
//! lost the race to another is never in it. While a replica's certificate
//! does not cover its tokens, its mints stop with 503 (specification, *When
//! the key manager is unavailable*). The signature comes before the commit,
//! so those mints also charge no tree and leave no mint log entry. A mint log
//! that cannot record after the commit leaves the call charged and no token
//! released, which fails closed.
//!
//! # What the caller is told
//!
//! A refusal by the rules is [`MintError::Refused`], a decision. A store or a
//! key that could not answer, or a record that could not be written, is an
//! outage answered with 503, never a decision (`AGENTS.md`, invariant 1). The
//! one exception is a signature refused for a reason that is not the
//! signer's: the rules and the signer then disagree, which is a decision that
//! could not be computed, and the caller is told `policy_error`.
//!
//! # Not in this module
//!
//! The stores themselves. The tree's record and the lineage records are the
//! Token Service's database (PostgreSQL in the specification); the mint log
//! is the Receipt WAL's mint record, which `tatarus-wal` defines. The
//! revocation list and the tree's taint are read by the caller before
//! [`mint`] and passed in [`MintInputs`]: reading them inside the same
//! transaction as the tree's record is not built.

use std::fmt;

use tatarus_core::{
    Jti, KeyId, Reason, ReasonKind, Refusal, ResourceUri, SpiffeId, Stage, TaintView, Txn,
    UnixMillis,
};

use crate::exchange::admit;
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

/// The version of a tree's stored record. The store gives it with every read
/// and changes it on every write; a commit names the version it read.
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
/// and [`mint`] reads only for a parent that has not expired, so a record
/// that is not found was lost: [`mint`] answers it as an outage, never as a
/// refusal of a token the issuer signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// The tree's record and the parent's lineage record.
    Found(Snapshot),
    /// No record for the parent's tree.
    NoTree,
    /// The tree's record and no lineage record under the parent's `jti`.
    NoLineage,
}

/// What a commit asks the store to write: both records, or neither.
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
    /// Reads the tree's record kept under `txn`, with its version, and the
    /// lineage record kept under `parent`.
    ///
    /// # Errors
    /// [`Unavailable`] when the store cannot answer.
    fn read(&mut self, txn: &Txn, parent: &Jti) -> Result<Stored, Unavailable>;

    /// A fresh, random `jti`.
    ///
    /// # Errors
    /// [`Unavailable`] when no random value can be drawn.
    fn fresh_jti(&mut self) -> Result<Jti, Unavailable>;

    /// Stores both records of `commit` in one transaction, or neither.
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
}

/// A token that may leave: charged to its tree and in the mint log.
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
    /// [`MintPorts::read`].
    Read,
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
            Self::Unavailable(Step::Read | Step::Jti)
            | Self::TreeMissing
            | Self::LineageMissing
            | Self::KeyUnavailable(_) => Reason::DependencyUnavailable,
            Self::Unavailable(Step::Commit | Step::Record) | Self::Contended | Self::JtiTaken => {
                Reason::RecordUnavailable
            }
            Self::Unsignable(_) => Reason::PolicyError,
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

/// Mints one child token of `parent` for `request`, as the module
/// documentation describes, and returns it once it may leave.
///
/// `parent` is verified against the Token Service's own keys. `now` is the
/// Token Service's authenticated time; it is the time of every attempt and of
/// the mint log's entry.
///
/// # Errors
/// [`MintError`]: the rules' refusal, or the first dependency that could not
/// answer. No token leaves with an error. A refusal by the rules, a read that
/// failed, a key that could not sign and a conflict on every attempt have
/// charged nothing. A commit that could not answer may have stored both
/// records, and a mint log that could not record follows a commit that did:
/// either leaves the call charged to the tree and no token released.
pub fn mint<P: MintPorts + ?Sized>(
    parent: &VerifiedToken,
    request: &ExchangeRequest,
    inputs: &MintInputs<'_>,
    key: &WorkingKey<'_>,
    ports: &mut P,
    now: UnixMillis,
) -> Result<Issued, MintError> {
    let claims = parent.claims();
    admit(claims, inputs.caller, inputs.audience_identity, now).map_err(MintError::Refused)?;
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
        };
        let minted = exchange(parent, request, &ctx, now).map_err(MintError::Refused)?;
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
        };
        match ports
            .commit(&commit)
            .map_err(|Unavailable| MintError::Unavailable(Step::Commit))?
        {
            Committed::Stored => {}
            // Another exchange of the tree committed first. The token signed
            // here is dropped unreleased, and the next attempt decides again
            // on what that exchange left.
            Committed::Conflict => continue,
            Committed::JtiTaken => return Err(MintError::JtiTaken),
        }
        let entry = MintEntry {
            claims: &minted.claims,
            key_id: key.key_id(),
            at: now,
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
