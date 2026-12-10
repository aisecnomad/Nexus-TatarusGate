//! Retention periods and legal holds (`OBS-107`, `OBS-108`, `OBS-110`, `OBS-111`, `RMP-075`).
//!
//! The architecture specification keeps receipts, approvals and approval
//! assertions for 400 days by default and request logs for 30. A legal hold
//! suspends deletion for the subjects or delegation trees it names, and
//! placing or lifting one is receipted.
//!
//! This module decides; it does not delete. A store asks
//! [`LegalHolds::disposition`] about each record a retention run looks at and
//! acts on the answer.
//!
//! # Deletion is the action that cannot be undone
//!
//! Every doubt in this module is resolved toward keeping the record:
//!
//! - **A hold is checked before the age.** A record a hold names is kept
//!   however old it is.
//! - **The age runs from when the ledger stored the record,** by the
//!   ledger's clock, never from a time the producing node wrote. A node that
//!   could back-date its receipts could otherwise have them deleted at the
//!   next run.
//! - **A record stored "in the future" is kept.** A clock that stepped back
//!   makes records look younger, never older.
//! - **A decision to delete names the hold history it was made under.** A
//!   [`DeletionWarrant`] carries the head of the hold statements at the time
//!   of the decision. A store that decides and deletes at different moments
//!   asks [`LegalHolds::still_permits`] before it deletes, so a hold placed
//!   in between stops the deletion.
//!
//! # A hold exists only with its receipt
//!
//! [`LegalHolds::place`] and [`LegalHolds::lift`] sign a statement with the
//! ledger's checkpoint root key before they change anything. If the Key
//! Manager cannot sign, nothing changes: no hold is placed without a receipt
//! and, more to the point, none is lifted without one. The statements form a
//! chain, each naming its position and the digest of the one before, and the
//! set of holds in force is exactly what [`LegalHolds::replay`] rebuilds from
//! that chain. Persisting the statements is therefore persisting the holds.
//!
//! # What this module does not do
//!
//! - **It does not authorise the operator.** The specification names no role
//!   that may place or lift a hold (`OBS-Q16`). The caller authenticates the
//!   operator and decides whether they may; this module records who it was.
//! - **It does not store the statements or anchor their head.** A chain cut
//!   short at its end still verifies. The caller keeps the head it last saw
//!   somewhere the statements' store cannot rewrite, and
//!   [`LegalHolds::replay`] refuses a chain that does not end there.
//! - **It does not suspend an erasure.** A hold that names a subject also
//!   suspends that subject's erasure from memory; that check belongs to the
//!   memory component.
//! - **It does not judge the clock.** The caller passes the time of the run.
//!   A clock that stepped forward makes every record look older than it is,
//!   and nothing here can tell. A retention run does not start while the
//!   ledger's clock is in doubt.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::audit::{RECEIPT_RETENTION, REQUEST_LOG_RETENTION};
use tatarus_core::{KeyId, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    KeyManager, KeyManagerError, RootKeyClass, RootSigner, SignError, Signer, sha256,
};
use tatarus_trust::TrustRoots;
use thiserror::Error;

use crate::chain::MAX_AUDIT_ENVELOPE_BYTES;

/// Schema identifier of a [`LegalHoldPayload`].
pub const LEGAL_HOLD_SCHEMA: &str = "tatarusgate/legal-hold/v1";

/// DSSE payload type of a [`LegalHoldPayload`]: the Audit Ledger's own
/// statement that a legal hold was placed or lifted. The type is covered by
/// the signature, so the checkpoint root key's signature on a hold statement
/// cannot be presented as a countersignature or a quarantine order.
pub const LEGAL_HOLD_PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.legal-hold.v1+json";

/// The most holds in force at once.
pub const MAX_ACTIVE_HOLDS: usize = 4_096;

/// The most subjects and trees one hold names, counted together. A matter
/// with more custodians is placed as several holds.
pub const MAX_HOLD_NAMES: usize = 256;

/// The longest hold identifier, in bytes.
pub const MAX_HOLD_ID_LEN: usize = 128;

/// The longest matter text, in bytes.
pub const MAX_MATTER_LEN: usize = 256;

/// The shortest period receipts, approvals and approval assertions may be
/// kept: 183 days.
///
/// The specification gives 400 days as a default and cites a duty to keep
/// logs at least six months, without saying whether the setting may go below
/// that (`OBS-Q16`). This crate refuses a shorter period. It is the reading
/// under which a mistaken setting cannot destroy evidence early.
pub const MIN_EVIDENCE_RETENTION: Duration = Duration::from_secs(183 * 24 * 60 * 60);

/// The longest retention period that can be set: 100 years.
pub const MAX_RETENTION: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// The largest canonical payload a hold statement may have: 47 KiB. Base64
/// grows a payload by a third inside its envelope, so a statement of this
/// size still serialises under the bound on an audit envelope with room for
/// the type and the signature. A hold whose statement would be larger is
/// refused and is placed as several holds.
pub const MAX_HOLD_STATEMENT_PAYLOAD_BYTES: usize = 47 * 1_024;

const JSON_LIMITS: Limits = Limits::new(MAX_AUDIT_ENVELOPE_BYTES, 8, 2_048);

/// The kinds of record a retention run deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordClass {
    /// A decision receipt (`OBS-107`).
    Receipt,
    /// An approval record (`OBS-108`).
    Approval,
    /// An approval assertion, kept with its approval record (`OBS-108`).
    ApprovalAssertion,
    /// A request log entry (`OBS-109`).
    RequestLog,
}

/// Why a set of retention periods was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PeriodError {
    /// A period is shorter than [`MIN_EVIDENCE_RETENTION`].
    #[error("{0:?} records must be kept at least 183 days")]
    TooShort(RecordClass),
    /// A period is longer than [`MAX_RETENTION`].
    #[error("{0:?} records cannot be kept longer than 100 years")]
    TooLong(RecordClass),
}

/// How long each kind of record is kept.
///
/// Approval assertions share the approvals' period: the specification keeps
/// an assertion with its approval record. Request logs are kept for 30 days;
/// the specification states that as a figure, not as a default, so it is not
/// a setting here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPeriods {
    receipts: Duration,
    approvals: Duration,
}

impl RetentionPeriods {
    /// 400 days for receipts, approvals and approval assertions.
    pub const DEFAULT: Self = Self {
        receipts: RECEIPT_RETENTION,
        approvals: RECEIPT_RETENTION,
    };

    /// Sets the periods for receipts and for approvals with their
    /// assertions.
    ///
    /// # Errors
    /// Returns [`PeriodError`] when a period is outside
    /// [`MIN_EVIDENCE_RETENTION`] to [`MAX_RETENTION`].
    pub fn new(receipts: Duration, approvals: Duration) -> Result<Self, PeriodError> {
        for (class, period) in [
            (RecordClass::Receipt, receipts),
            (RecordClass::Approval, approvals),
        ] {
            if period < MIN_EVIDENCE_RETENTION {
                return Err(PeriodError::TooShort(class));
            }
            if period > MAX_RETENTION {
                return Err(PeriodError::TooLong(class));
            }
        }
        Ok(Self {
            receipts,
            approvals,
        })
    }

    /// How long a record of `class` is kept.
    #[must_use]
    pub const fn period(&self, class: RecordClass) -> Duration {
        match class {
            RecordClass::Receipt => self.receipts,
            RecordClass::Approval | RecordClass::ApprovalAssertion => self.approvals,
            RecordClass::RequestLog => REQUEST_LOG_RETENTION,
        }
    }
}

impl Default for RetentionPeriods {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The name an operator gives a hold: 1 to 128 of `A-Z a-z 0-9 . _ -`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HoldId(String);

impl HoldId {
    /// Reads a hold identifier.
    ///
    /// # Errors
    /// Returns [`HoldError::InvalidId`] for an empty or over-long name or
    /// one with any other character.
    pub fn parse(raw: &str) -> Result<Self, HoldError> {
        let well_formed = !raw.is_empty()
            && raw.len() <= MAX_HOLD_ID_LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if well_formed {
            Ok(Self(raw.to_owned()))
        } else {
            Err(HoldError::InvalidId)
        }
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HoldId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for HoldId {
    type Error = HoldError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<HoldId> for String {
    fn from(id: HoldId) -> Self {
        id.0
    }
}

/// The subjects and delegation trees a hold names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldScope {
    subjects: BTreeSet<Subject>,
    trees: BTreeSet<Txn>,
}

impl HoldScope {
    /// Builds a scope. A subject or tree given twice counts once.
    ///
    /// # Errors
    /// Returns [`HoldError::EmptyScope`] when nothing is named, and
    /// [`HoldError::TooManyNames`] above [`MAX_HOLD_NAMES`].
    pub fn new(
        subjects: impl IntoIterator<Item = Subject>,
        trees: impl IntoIterator<Item = Txn>,
    ) -> Result<Self, HoldError> {
        let subjects: BTreeSet<Subject> = subjects.into_iter().collect();
        let trees: BTreeSet<Txn> = trees.into_iter().collect();
        let names = subjects.len().saturating_add(trees.len());
        if names == 0 {
            return Err(HoldError::EmptyScope);
        }
        if names > MAX_HOLD_NAMES {
            return Err(HoldError::TooManyNames);
        }
        Ok(Self { subjects, trees })
    }

    /// The subjects the hold names.
    #[must_use]
    pub const fn subjects(&self) -> &BTreeSet<Subject> {
        &self.subjects
    }

    /// The delegation trees the hold names.
    #[must_use]
    pub const fn trees(&self) -> &BTreeSet<Txn> {
        &self.trees
    }
}

/// What an operator asks for when placing a hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldOrder {
    /// The name of the hold. No other hold in force may carry it.
    pub id: HoldId,
    /// The matter the hold is for, as the operator states it: a case
    /// reference, not a narrative. 1 to [`MAX_MATTER_LEN`] bytes of
    /// printable ASCII, not all spaces; a reference in another script is
    /// transliterated. It is written into the signed statement.
    pub matter: String,
    /// What the hold names.
    pub scope: HoldScope,
}

/// A hold in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHold {
    /// The matter the hold is for.
    pub matter: String,
    /// What the hold names.
    pub scope: HoldScope,
    /// Who placed it, as the caller authenticated them.
    pub placed_by: Subject,
    /// When it was placed, by the ledger's clock.
    pub placed_at: UnixMillis,
}

/// Whether a statement places a hold or lifts one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldAction {
    /// The hold was placed.
    Place,
    /// The hold was lifted.
    Lift,
}

/// What the Audit Ledger attests when a hold is placed or lifted (`OBS-111`).
///
/// Everything a reader needs is inside the signed body: which hold, what it
/// names, who ordered the change and when, and where the statement stands in
/// the chain. A statement that lifts a hold repeats what the hold named, so
/// the receipt of a lift says on its own what was released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegalHoldPayload {
    /// Always [`LEGAL_HOLD_SCHEMA`].
    pub schema: String,
    /// The Audit Ledger that signed.
    pub ledger_id: SpiffeId,
    /// Identifier of the [`RootKeyClass::LedgerCheckpoint`] key that signed.
    pub ledger_key_id: KeyId,
    /// Position of this statement in the chain, from 1.
    pub seq: u64,
    /// SHA-256 of the canonical payload of the statement before this one.
    /// Absent on the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_statement_digest: Option<Sha256Digest>,
    /// Whether the hold was placed or lifted.
    pub action: HoldAction,
    /// The hold.
    pub hold_id: HoldId,
    /// The matter the hold is for.
    pub matter: String,
    /// The subjects the hold names, ascending, each once.
    pub subjects: Vec<Subject>,
    /// The delegation trees the hold names, ascending, each once.
    pub trees: Vec<Txn>,
    /// Who ordered the change, as the caller authenticated them.
    pub operator: Subject,
    /// When the ledger made the change.
    pub at: UnixMillis,
}

/// The end of the chain of hold statements: how many there are and the
/// digest of the last one's canonical payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldHead {
    /// Position of the last statement, from 1.
    pub seq: u64,
    /// SHA-256 of its canonical payload.
    pub digest: Sha256Digest,
}

/// Why a hold operation or a replay was refused. Nothing changed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HoldError {
    /// The hold identifier is empty, too long or holds a character outside
    /// `A-Z a-z 0-9 . _ -`.
    #[error("the hold identifier is not well formed")]
    InvalidId,
    /// The matter is blank, too long or holds a character outside
    /// printable ASCII.
    #[error("the matter is blank, too long or holds a character outside printable ASCII")]
    InvalidMatter,
    /// The hold names no subject and no tree.
    #[error("the hold names nothing")]
    EmptyScope,
    /// The hold names more than [`MAX_HOLD_NAMES`] subjects and trees.
    #[error("the hold names more than {MAX_HOLD_NAMES} subjects and trees")]
    TooManyNames,
    /// [`MAX_ACTIVE_HOLDS`] holds are already in force. This refusal leaves
    /// records unprotected that the operator meant to hold: the caller must
    /// report it as a failure and must not let a retention run pass for it.
    #[error("{MAX_ACTIVE_HOLDS} holds are already in force")]
    TooManyHolds,
    /// A hold with this identifier is already in force.
    #[error("hold {0} is already in force")]
    AlreadyPlaced(HoldId),
    /// No hold with this identifier is in force.
    #[error("hold {0} is not in force")]
    NotPlaced(HoldId),
    /// The statement would be larger than
    /// [`MAX_HOLD_STATEMENT_PAYLOAD_BYTES`].
    #[error("the hold statement is too large to sign")]
    StatementTooLarge,
    /// The Key Manager could not sign the statement. The hold set is as it
    /// was: an order the ledger cannot attest is not carried out.
    #[error("the key manager could not sign the hold statement: {0}")]
    KeyManager(KeyManagerError),
    /// The statement could not be encoded or signed.
    #[error("the hold statement could not be produced: {0}")]
    Statement(String),
    /// A statement in a replayed chain does not verify or does not follow
    /// from the one before it.
    #[error("hold statement {seq} is refused: {reason}")]
    InvalidStatement {
        /// Position the statement was read at, from 1.
        seq: u64,
        /// What was wrong with it.
        reason: &'static str,
    },
    /// The replayed chain does not end where the caller's anchor says it
    /// ends: statements are missing from its end, or there are more than the
    /// caller knew of.
    #[error("the hold statements do not end at the anchored head")]
    HeadMismatch,
}

/// What a retention run needs to know about one stored record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredRecord<'a> {
    /// What kind of record it is.
    pub class: RecordClass,
    /// When the ledger stored it, by the ledger's own clock. Not a time the
    /// producing node wrote.
    pub stored_at: UnixMillis,
    /// The subject the record is about, when it has one.
    pub sub: Option<&'a Subject>,
    /// The delegation tree the record belongs to, when it has one.
    pub txn: Option<&'a Txn>,
}

/// A decision that a record's retention period has passed and no hold names
/// it, with the state of the holds the decision was made under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionWarrant {
    holds_head: Option<HoldHead>,
    decided_at: UnixMillis,
}

impl DeletionWarrant {
    /// When the decision was made.
    #[must_use]
    pub const fn decided_at(&self) -> UnixMillis {
        self.decided_at
    }

    /// The head of the hold statements when the decision was made.
    #[must_use]
    pub const fn holds_head(&self) -> Option<&HoldHead> {
        self.holds_head.as_ref()
    }
}

/// What a retention run does with one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition<'a> {
    /// A legal hold names the record's subject or tree. It is kept whatever
    /// its age (`OBS-110`).
    Held {
        /// A hold that names it. When several do, the first by identifier.
        hold: &'a HoldId,
    },
    /// The retention period has not passed.
    Retained {
        /// The last instant at which the record is still kept.
        until: UnixMillis,
    },
    /// The period has passed and no hold names the record. It may be
    /// deleted, under this warrant.
    Expired(DeletionWarrant),
}

/// The legal holds in force, and the chain of statements that put them
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHolds {
    ledger_id: SpiffeId,
    active: BTreeMap<HoldId, ActiveHold>,
    by_subject: BTreeMap<Subject, BTreeSet<HoldId>>,
    by_tree: BTreeMap<Txn, BTreeSet<HoldId>>,
    head: Option<HoldHead>,
}

impl LegalHolds {
    /// A ledger with no hold and no statement.
    #[must_use]
    pub const fn new(ledger_id: SpiffeId) -> Self {
        Self {
            ledger_id,
            active: BTreeMap::new(),
            by_subject: BTreeMap::new(),
            by_tree: BTreeMap::new(),
            head: None,
        }
    }

    /// Places a hold and returns the signed statement that is its receipt
    /// (`OBS-110`, `OBS-111`).
    ///
    /// The statement is signed before the hold takes effect. The caller
    /// stores it: the statements are the durable form of the holds, and
    /// [`replay`](Self::replay) rebuilds this value from them.
    ///
    /// `operator` is the person or service the caller authenticated and
    /// authorised. This function records it and does not judge it.
    ///
    /// # Errors
    /// Returns [`HoldError`] and changes nothing when the order is malformed,
    /// the identifier is in use, the table is full or the Key Manager cannot
    /// sign.
    pub fn place(
        &mut self,
        order: HoldOrder,
        operator: &Subject,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<Envelope, HoldError> {
        if !matter_is_well_formed(&order.matter) {
            return Err(HoldError::InvalidMatter);
        }
        if self.active.contains_key(&order.id) {
            return Err(HoldError::AlreadyPlaced(order.id));
        }
        if self.active.len() >= MAX_ACTIVE_HOLDS {
            return Err(HoldError::TooManyHolds);
        }
        let hold = ActiveHold {
            matter: order.matter,
            scope: order.scope,
            placed_by: operator.clone(),
            placed_at: now,
        };
        let (statement, head) = self.sign(
            HoldAction::Place,
            &order.id,
            &hold,
            operator,
            key_manager,
            now,
        )?;
        self.insert(order.id, hold);
        self.head = Some(head);
        Ok(statement)
    }

    /// Lifts a hold and returns the signed statement that is its receipt
    /// (`OBS-110`, `OBS-111`).
    ///
    /// The statement is signed before the hold is removed. If the Key
    /// Manager cannot sign, the hold stays in force: nothing a hold protects
    /// becomes deletable without a receipt that says who released it.
    ///
    /// # Errors
    /// Returns [`HoldError`] and changes nothing when no such hold is in
    /// force or the Key Manager cannot sign.
    pub fn lift(
        &mut self,
        id: &HoldId,
        operator: &Subject,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<Envelope, HoldError> {
        let Some(hold) = self.active.get(id) else {
            return Err(HoldError::NotPlaced(id.clone()));
        };
        let (statement, head) =
            self.sign(HoldAction::Lift, id, hold, operator, key_manager, now)?;
        self.remove(id);
        self.head = Some(head);
        Ok(statement)
    }

    /// Rebuilds the holds in force from the chain of statements, oldest
    /// first.
    ///
    /// Every statement must be signed by a ledger checkpoint root that
    /// `roots` pins and that was in force when the statement was made, be in
    /// canonical form, name `ledger_id`, stand at the next position and name
    /// the digest of the statement before it. A statement that places a hold
    /// already in force, or lifts one that is not, or lifts a hold while
    /// describing it differently from the statement that placed it, is
    /// refused.
    ///
    /// `anchor` is the head the caller last recorded outside the statements'
    /// own store, or `None` when it recorded that there are no statements.
    /// The chain must end exactly there. Without that comparison a store
    /// that dropped the newest statements would hand back a chain that
    /// verifies and is missing the newest holds.
    ///
    /// # Errors
    /// Returns [`HoldError::InvalidStatement`] naming the first statement
    /// that fails, or [`HoldError::HeadMismatch`].
    pub fn replay<'a>(
        ledger_id: SpiffeId,
        statements: impl IntoIterator<Item = &'a Envelope>,
        roots: &TrustRoots,
        anchor: Option<&HoldHead>,
    ) -> Result<Self, HoldError> {
        let mut holds = Self::new(ledger_id);
        for statement in statements {
            let seq = holds.next_seq()?;
            let refuse = |reason| HoldError::InvalidStatement { seq, reason };
            let body = verify_statement(statement, roots).map_err(refuse)?;
            if body.ledger_id != holds.ledger_id {
                return Err(refuse("it was made by another ledger"));
            }
            if body.seq != seq {
                return Err(refuse("it is not at the next position"));
            }
            if body.prev_statement_digest.as_ref() != holds.head.as_ref().map(|head| &head.digest) {
                return Err(refuse("it does not follow the statement before it"));
            }
            if !matter_is_well_formed(&body.matter) {
                return Err(refuse("its matter is not well formed"));
            }
            if !is_strictly_ascending(&body.subjects) || !is_strictly_ascending(&body.trees) {
                return Err(refuse("its names are not in ascending order, each once"));
            }
            let scope = HoldScope::new(body.subjects.iter().cloned(), body.trees.iter().cloned())
                .map_err(|_| refuse("it names nothing or too much"))?;
            match body.action {
                HoldAction::Place => {
                    if holds.active.contains_key(&body.hold_id) {
                        return Err(refuse("it places a hold that is already in force"));
                    }
                    if holds.active.len() >= MAX_ACTIVE_HOLDS {
                        return Err(refuse("it places more holds than can be in force"));
                    }
                    holds.insert(
                        body.hold_id.clone(),
                        ActiveHold {
                            matter: body.matter.clone(),
                            scope,
                            placed_by: body.operator.clone(),
                            placed_at: body.at,
                        },
                    );
                }
                HoldAction::Lift => {
                    let Some(placed) = holds.active.get(&body.hold_id) else {
                        return Err(refuse("it lifts a hold that is not in force"));
                    };
                    if placed.scope != scope || placed.matter != body.matter {
                        return Err(refuse("it describes the hold differently from its placing"));
                    }
                    holds.remove(&body.hold_id);
                }
            }
            holds.head = Some(HoldHead {
                seq,
                digest: sha256(&statement.payload),
            });
        }
        if holds.head.as_ref() != anchor {
            return Err(HoldError::HeadMismatch);
        }
        Ok(holds)
    }

    /// The end of the chain of statements, or `None` before the first. The
    /// caller records it after every [`place`](Self::place) and
    /// [`lift`](Self::lift), somewhere the statements' store cannot rewrite,
    /// and passes it to [`replay`](Self::replay).
    #[must_use]
    pub const fn head(&self) -> Option<&HoldHead> {
        self.head.as_ref()
    }

    /// The holds in force, by identifier.
    pub fn active(&self) -> impl Iterator<Item = (&HoldId, &ActiveHold)> {
        self.active.iter()
    }

    /// How many holds are in force.
    #[must_use]
    pub fn len(&self) -> usize {
        self.active.len()
    }

    /// Whether no hold is in force.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    /// A hold that names this subject or this tree, if any: the first by
    /// identifier.
    #[must_use]
    pub fn holding(&self, sub: Option<&Subject>, txn: Option<&Txn>) -> Option<&HoldId> {
        let by_subject = sub
            .and_then(|sub| self.by_subject.get(sub))
            .and_then(BTreeSet::first);
        let by_tree = txn
            .and_then(|txn| self.by_tree.get(txn))
            .and_then(BTreeSet::first);
        match (by_subject, by_tree) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (found, None) | (None, found) => found,
        }
    }

    /// What a retention run at `now` does with `record` (`OBS-107`,
    /// `OBS-108`, `OBS-110`).
    ///
    /// A record a hold names is kept. Otherwise it is kept through the last
    /// instant of its period (a receipt stored 400 days ago to the
    /// millisecond is still kept) and may be deleted after it.
    #[must_use]
    pub fn disposition(
        &self,
        periods: &RetentionPeriods,
        record: &StoredRecord<'_>,
        now: UnixMillis,
    ) -> Disposition<'_> {
        if let Some(hold) = self.holding(record.sub, record.txn) {
            return Disposition::Held { hold };
        }
        let period = periods.period(record.class);
        // `since` is zero for a record stored after `now`, so a clock that
        // stepped back keeps the record.
        if now.since(record.stored_at) > period {
            Disposition::Expired(DeletionWarrant {
                holds_head: self.head.clone(),
                decided_at: now,
            })
        } else {
            Disposition::Retained {
                until: record.stored_at.plus(period),
            }
        }
    }

    /// Whether the holds are as they were when `warrant` was issued. A
    /// store that does not delete in the same step in which it asked for the
    /// disposition calls this first, and asks again when it answers false.
    #[must_use]
    pub fn still_permits(&self, warrant: &DeletionWarrant) -> bool {
        self.head == warrant.holds_head
    }

    fn next_seq(&self) -> Result<u64, HoldError> {
        self.head
            .as_ref()
            .map_or(Some(1), |head| head.seq.checked_add(1))
            .ok_or_else(|| HoldError::Statement("the statement chain is full".to_owned()))
    }

    /// Signs the statement for `action` on `hold`. Changes nothing.
    fn sign(
        &self,
        action: HoldAction,
        id: &HoldId,
        hold: &ActiveHold,
        operator: &Subject,
        key_manager: &dyn KeyManager,
        now: UnixMillis,
    ) -> Result<(Envelope, HoldHead), HoldError> {
        let seq = self.next_seq()?;
        let signer = RootSigner::new(key_manager, RootKeyClass::LedgerCheckpoint, &self.ledger_id)
            .map_err(HoldError::KeyManager)?;
        let body = LegalHoldPayload {
            schema: LEGAL_HOLD_SCHEMA.to_owned(),
            ledger_id: self.ledger_id.clone(),
            ledger_key_id: signer.key_id(),
            seq,
            prev_statement_digest: self.head.as_ref().map(|head| head.digest),
            action,
            hold_id: id.clone(),
            matter: hold.matter.clone(),
            subjects: hold.scope.subjects.iter().cloned().collect(),
            trees: hold.scope.trees.iter().cloned().collect(),
            operator: operator.clone(),
            at: now,
        };
        let bytes =
            canonical_bytes_of(&body).map_err(|error| HoldError::Statement(error.to_string()))?;
        if bytes.len() > MAX_HOLD_STATEMENT_PAYLOAD_BYTES {
            return Err(HoldError::StatementTooLarge);
        }
        // The Key Manager answered for the public key a moment ago and may
        // still refuse or fail the signature. The caller is told which.
        let statement = match dsse::sign(LEGAL_HOLD_PAYLOAD_TYPE, &bytes, &[&signer]) {
            Ok(statement) => statement,
            Err(dsse::DsseError::Sign(error)) => {
                return Err(HoldError::KeyManager(match error {
                    SignError::Unavailable => KeyManagerError::Unavailable,
                    SignError::Denied => KeyManagerError::AccessDenied,
                    SignError::Failed => KeyManagerError::Failed,
                }));
            }
            Err(error) => return Err(HoldError::Statement(error.to_string())),
        };
        let head = HoldHead {
            seq,
            digest: sha256(&bytes),
        };
        Ok((statement, head))
    }

    fn insert(&mut self, id: HoldId, hold: ActiveHold) {
        for subject in &hold.scope.subjects {
            self.by_subject
                .entry(subject.clone())
                .or_default()
                .insert(id.clone());
        }
        for tree in &hold.scope.trees {
            self.by_tree
                .entry(tree.clone())
                .or_default()
                .insert(id.clone());
        }
        self.active.insert(id, hold);
    }

    fn remove(&mut self, id: &HoldId) {
        let Some(hold) = self.active.remove(id) else {
            return;
        };
        for subject in &hold.scope.subjects {
            if let Some(holds) = self.by_subject.get_mut(subject) {
                holds.remove(id);
                if holds.is_empty() {
                    self.by_subject.remove(subject);
                }
            }
        }
        for tree in &hold.scope.trees {
            if let Some(holds) = self.by_tree.get_mut(tree) {
                holds.remove(id);
                if holds.is_empty() {
                    self.by_tree.remove(tree);
                }
            }
        }
    }
}

/// Checks one statement on its own: type, signature, canonical form, schema
/// and that the root that signed was in force when it says it was made.
fn verify_statement(
    statement: &Envelope,
    roots: &TrustRoots,
) -> Result<LegalHoldPayload, &'static str> {
    if statement.payload_type != LEGAL_HOLD_PAYLOAD_TYPE {
        return Err("it is not a legal hold statement");
    }
    let resolve_root = |id: &KeyId| {
        roots
            .roots()
            .iter()
            .filter(|root| root.class == RootKeyClass::LedgerCheckpoint)
            .find(|root| root.key.key_id() == *id)
            .map(|root| root.key.clone())
    };
    let verified = dsse::verify(statement, &resolve_root, MAX_AUDIT_ENVELOPE_BYTES)
        .map_err(|_| "its signature does not verify under a pinned ledger root")?;
    let body: LegalHoldPayload =
        parse_as(verified.payload(), &JSON_LIMITS).map_err(|_| "its payload does not parse")?;
    let canonical = canonical_bytes_of(&body).map_err(|_| "its payload cannot be re-encoded")?;
    if canonical != verified.payload() {
        return Err("its payload is not in canonical form");
    }
    if body.schema != LEGAL_HOLD_SCHEMA {
        return Err("its schema is not the legal hold schema");
    }
    if !verified.is_signed_by(&body.ledger_key_id) {
        return Err("it was not signed by the ledger key it names");
    }
    let root_in_force = roots
        .roots_for(RootKeyClass::LedgerCheckpoint, body.at)
        .any(|root| root.key.key_id() == body.ledger_key_id);
    if !root_in_force {
        return Err("the ledger root was not in force when it was made");
    }
    Ok(body)
}

/// The matter is read by the people who later decide whether a hold may be
/// lifted, out of a signed statement. Printable ASCII is the whole alphabet:
/// that leaves no control character, no direction override and no invisible
/// character with which the text shown could differ from the text signed.
fn matter_is_well_formed(matter: &str) -> bool {
    matter.len() <= MAX_MATTER_LEN
        && matter.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        && matter.bytes().any(|b| b.is_ascii_graphic())
}

fn is_strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| match pair {
        [first, second] => first < second,
        _ => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The indexes keep no entry for a subject or tree that no hold names.
    /// What the ledger remembers is bounded by the holds in force, not by
    /// every hold there has ever been.
    #[test]
    fn lifting_the_last_hold_on_a_name_drops_its_index_entry() {
        let ledger =
            SpiffeId::parse("spiffe://prod.tatarus.internal/ns/tatarus-system/sa/audit-ledger")
                .unwrap();
        let subject = Subject::parse("usr_0000000000000001").unwrap();
        let tree = Txn::from_random([7; 16]);
        let first = HoldId::parse("a").unwrap();
        let second = HoldId::parse("b").unwrap();

        let mut holds = LegalHolds::new(ledger);
        for id in [&first, &second] {
            holds.insert(
                id.clone(),
                ActiveHold {
                    matter: "matter".to_owned(),
                    scope: HoldScope::new([subject.clone()], [tree.clone()]).unwrap(),
                    placed_by: subject.clone(),
                    placed_at: UnixMillis(0),
                },
            );
        }

        holds.remove(&first);
        assert_eq!(holds.by_subject.get(&subject).map(BTreeSet::len), Some(1));
        assert_eq!(holds.by_tree.get(&tree).map(BTreeSet::len), Some(1));
        assert_eq!(holds.holding(Some(&subject), Some(&tree)), Some(&second));

        holds.remove(&second);
        assert!(holds.active.is_empty());
        assert!(holds.by_subject.is_empty());
        assert!(holds.by_tree.is_empty());
        assert_eq!(holds.holding(Some(&subject), Some(&tree)), None);
    }
}
