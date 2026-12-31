//! Delegation records, dispatch intents and settlement of running totals.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{
    BackendName, Jti, OperationId, Outcome, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis,
};
use tatarus_registry::StateIsolation;
use tatarus_token::{Intent, Lineage, Standing, TreeRecord, Version};
use tatarus_wal::client::MAX_REPLICAS;
use tatarus_wal::reconcile::Attested;
use tatarus_wal::server::MAX_STATEMENT_SKEW;
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome};

use super::{
    HeldIntent, IntentDecision, IntentWitnesses, IssuedTokenMeta, MintError, MintedToken,
    OfferedIntent, PodBindingChange, PodBindingRecord, PodBindingState, Takeback, TokenService,
    TransactionalStore, Withdrawn,
};

#[cfg(doc)]
use super::{ENDED_SESSION_RETENTION, ExchangeRequest};
#[cfg(doc)]
use crate::entry_file::MinimalBackendEntry;
#[cfg(doc)]
use tatarus_core::limits::delegation::CALLS_PER_TREE;
#[cfg(doc)]
use tatarus_token::{MintError as CoreMintError, MintPorts};

/// The longest an intent's call deadline may be after the time the intent was written.
///
/// One hour is the ceiling a dispatch recorder may be configured with
/// (`MAX_CALL_WINDOW_CEILING` in `tatarus-dispatch-record`), so an intent with a longer window
/// is not one an enforcement point writes. If that ceiling is ever raised and this is not,
/// the Token Service refuses the longer intents, and nothing is minted for their calls.
///
/// It is also how long an intent stays on record after its call deadline: see
/// [`TokenService::register_durable_intent`].
pub const MAX_INTENT_CALL_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The most dispatch intents the service keeps on record at once (proposed).
///
/// An intent is on record from the moment it is read until one call window after its call
/// deadline, so at most two hours and one minute, and as long again from the last time
/// another record was offered for its operation. The service refuses a new one at this
/// count, and nothing is minted for its call, until the oldest have aged out. A deployment
/// may keep fewer ([`TokenService::set_intent_capacity`]), never more.
pub const MAX_INTENTS_ON_RECORD: usize = 262_144;

/// Durable delegation-tree (`txn`) metadata maintained alongside [`tatarus_token::TreeRecord`] (`RMP-031`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxnRecord {
    /// Root delegation tree ID (`del-<uuid>`).
    pub txn: Txn,
    /// Originating human handle or scheduled workload SPIFFE ID (`sub`).
    pub sub: Subject,
    /// Originating OAuth `client_id`.
    pub client_id: BackendName,
    /// Optional IdP session start time (`None` for 2-legged scheduled service roots).
    pub session_started_at: Option<UnixMillis>,
    /// Declared [`StateIsolation`] of the root/participating agents (`RMP-031`).
    pub state_isolation: StateIsolation,
    /// Whether High-Assurance Mode is active for this tree (`RMP-031`).
    pub high_assurance: bool,
    /// Optional logical agent label inside a shared runtime (`REV-022`).
    pub advisory_label: Option<String>,
    /// Timestamp when the tree started.
    pub started_at: UnixMillis,
    /// Timestamp when the tree expires (`<= started_at + 8h`).
    pub expires_at: UnixMillis,
    /// Most recent verified direct/SVID actor proof timestamp.
    pub last_actor_pop_at: UnixMillis,
    /// Initial agentic hop budget of the tree.
    pub initial_hops: u8,
    /// Total tokens minted across this delegation tree (`<= CALLS_PER_TREE`).
    pub calls_minted: u32,
}

/// Until when an operation is kept on record once a second record has been read for it at
/// `now`: the allowed clock skew and two call windows.
///
/// A record an enforcement point could have written by `now` carries a time no later than
/// `now` plus [`MAX_STATEMENT_SKEW`] and a call deadline at most [`MAX_INTENT_CALL_WINDOW`]
/// after that, and would itself stay on record one call window past its deadline.
pub(super) fn contradiction_kept_until(now: UnixMillis) -> UnixMillis {
    now.plus(MAX_STATEMENT_SKEW)
        .plus(MAX_INTENT_CALL_WINDOW)
        .plus(MAX_INTENT_CALL_WINDOW)
}

impl IntentWitnesses {
    fn confirmed(&self) -> bool {
        self.pending.is_none()
    }

    fn observe(&mut self, replica: &SpiffeId) -> Option<IntentRegistration> {
        let Some(holders) = &mut self.pending else {
            return Some(IntentRegistration::AlreadyHeld);
        };
        if holders.contains(replica) {
            return None;
        }
        if holders.len().saturating_add(1) == self.quorum {
            self.pending = None;
            return Some(IntentRegistration::Stored);
        }
        holders.push(replica.clone());
        None
    }
}

impl TransactionalStore {
    /// Stores a new tree with the lineage record of its root token.
    pub(super) fn open_tree(
        &mut self,
        tree: TreeRecord,
        record: TxnRecord,
        root: Jti,
        lineage: Lineage,
        meta: IssuedTokenMeta,
    ) {
        let txn = record.txn.clone();
        self.ends.insert((record.expires_at, txn.clone()));
        self.tokens.insert(txn.clone(), vec![root.clone()]);
        self.trees.insert(txn, (tree, Version(1), record));
        self.lineages.insert(root, (lineage, meta));
    }

    /// Drops one tree with the lineage records of its tokens. Reservations and the operations
    /// that made them are not the tree's and stay, as they do when a tree ends.
    fn drop_tree(&mut self, txn: &Txn) {
        if let Some((_, _, record)) = self.trees.remove(txn) {
            self.ends.remove(&(record.expires_at, txn.clone()));
        }
        for jti in self.tokens.remove(txn).unwrap_or_default() {
            self.lineages.remove(&jti);
        }
    }

    /// Stores the lineage record of a token minted in `txn`.
    pub(super) fn add_token(
        &mut self,
        txn: &Txn,
        jti: Jti,
        lineage: Lineage,
        meta: IssuedTokenMeta,
    ) {
        self.tokens
            .entry(txn.clone())
            .or_default()
            .push(jti.clone());
        self.lineages.insert(jti, (lineage, meta));
    }

    /// Takes `offered` for its operation, after dropping every intent that is due to go off
    /// the record. At most `capacity` are on record.
    ///
    /// The questions are asked in this order, and the first that applies is the answer:
    ///
    /// 1. **Is a record held for the operation?** Another record contradicts it, whatever
    ///    the other record says and whether or not it could have been taken alone: the
    ///    operation is marked, and from then on every record offered for it is refused, the
    ///    first one too.
    /// 2. **Could an enforcement point have written it?** A call deadline that is not after
    ///    the record's own time, or more than [`MAX_INTENT_CALL_WINDOW`] after it, or a time
    ///    further ahead of `now` than a Receipt WAL replica allows, is refused.
    /// 3. **Is there still something to keep it for?** An intent is on record until one call
    ///    window past its call deadline. One first read later than that is not kept.
    /// 4. **Is there room?**
    ///
    /// **Why an intent is kept past its deadline.** So that another intent for the operation
    /// written before that deadline is refused whenever it is read: such an intent's own
    /// deadline is at most one call window later, so by the time the first is dropped the
    /// other has expired. A mint is refused once its intent's deadline has passed, so nothing
    /// can be minted against an intent that is on record only for this.
    ///
    /// **Why a contradicted operation is kept longer.** A record that was refused once must
    /// not be taken later. One that an enforcement point could have written by now has a
    /// deadline at most a call window and the allowed skew ahead, and would itself stay on
    /// record a call window past that. The operation is kept that long from the moment the
    /// other record is read ([`contradiction_kept_until`]), so the refused record has aged
    /// out before the operation has.
    pub(super) fn hold_intent(
        &mut self,
        offered: OfferedIntent,
        now: UnixMillis,
        capacity: usize,
    ) -> Result<IntentRegistration, IntentRefused> {
        self.hold_observation(offered, now, capacity, None)?
            .ok_or(IntentRefused::Conflicting)
    }

    /// A provisional intent occupies the same slot as a confirmed one. Never
    /// expose a single observation while updating votes, even on conflicts.
    pub(super) fn hold_observation(
        &mut self,
        offered: OfferedIntent,
        now: UnixMillis,
        capacity: usize,
        witness: Option<(&SpiffeId, usize)>,
    ) -> Result<Option<IntentRegistration>, IntentRefused> {
        if witness.is_some_and(|(_, quorum)| !(2..=MAX_REPLICAS).contains(&quorum)) {
            return Err(IntentRefused::InvalidQuorum);
        }
        while self
            .intents_forgotten_at
            .first()
            .is_some_and(|(forgotten_at, _)| *forgotten_at <= now)
        {
            if let Some((_, operation)) = self.intents_forgotten_at.pop_first() {
                self.intents.remove(&operation);
            }
        }
        let OfferedIntent {
            intent,
            decision,
            backend,
            tool,
            record,
            writer,
            written_at,
        } = offered;
        let expired = intent.call_deadline <= now;
        if let Some(held) = self.intents.get_mut(&intent.operation) {
            // Changing the threshold or switching to a direct reader cannot
            // complete an earlier quorum or keep a prior decision usable.
            if held.record != record
                || held.witnesses.as_ref().map(|w| w.quorum) != witness.map(|(_, quorum)| quorum)
            {
                held.contradicted = true;
                let keep_until = contradiction_kept_until(now);
                if keep_until > held.forgotten_at {
                    self.intents_forgotten_at
                        .remove(&(held.forgotten_at, intent.operation.clone()));
                    self.intents_forgotten_at
                        .insert((keep_until, intent.operation.clone()));
                    held.forgotten_at = keep_until;
                }
            }
            return if held.contradicted {
                Err(IntentRefused::Conflicting)
            } else if expired {
                Ok(Some(IntentRegistration::Expired))
            } else if let (Some(votes), Some((replica, _))) = (&mut held.witnesses, witness) {
                Ok(votes.observe(replica))
            } else {
                Ok(Some(IntentRegistration::AlreadyHeld))
            };
        }
        let no_such_window = intent.call_deadline <= written_at
            || intent.call_deadline > written_at.plus(MAX_INTENT_CALL_WINDOW)
            || written_at > now.plus(MAX_STATEMENT_SKEW);
        if no_such_window {
            return Err(IntentRefused::OutsideCallWindow);
        }
        let forgotten_at = intent.call_deadline.plus(MAX_INTENT_CALL_WINDOW);
        if forgotten_at <= now {
            return Ok(Some(IntentRegistration::Expired));
        }
        if self.intents.len() >= capacity {
            return Err(IntentRefused::Full);
        }
        self.intents_forgotten_at
            .insert((forgotten_at, intent.operation.clone()));
        self.intents.insert(
            intent.operation.clone(),
            HeldIntent {
                intent,
                decision,
                backend,
                tool,
                record,
                writer,
                witnesses: witness.map(|(replica, quorum)| IntentWitnesses {
                    quorum,
                    pending: Some(vec![replica.clone()]),
                }),
                contradicted: false,
                minted: false,
                forgotten_at,
            },
        );
        Ok(if expired {
            Some(IntentRegistration::Expired)
        } else if witness.is_some() {
            None
        } else {
            Some(IntentRegistration::Stored)
        })
    }

    /// The intent a mint for `operation` is checked against: the confirmed record, unless a
    /// second record was read for the operation. "When two different ones are written for
    /// `operation`, the reader gives neither" ([`MintPorts::read_intent`]).
    pub(super) fn intent_for(&self, operation: &OperationId) -> Option<&HeldIntent> {
        self.intents.get(operation).filter(|held| {
            !held.contradicted
                && held
                    .witnesses
                    .as_ref()
                    .is_none_or(IntentWitnesses::confirmed)
        })
    }

    /// Drops every tree that has ended by `now`, with the lineage records of its tokens, and
    /// says how many trees went.
    ///
    /// A tree's end is fixed when it is opened and no token outlives it, so nothing can be
    /// minted from what is dropped: a parent whose tree is gone is refused as one whose tree
    /// has ended is. Each tree mints at most [`CALLS_PER_TREE`] tokens, so the records held are
    /// bounded by the trees that are live.
    ///
    /// Reservations against cumulative limits are kept, with the operations that made them:
    /// their windows outlast a tree, and an operation that reserved once must not reserve again.
    pub(super) fn drop_ended_trees(&mut self, now: UnixMillis) -> Vec<Txn> {
        let mut dropped = Vec::new();
        while self
            .ends
            .first()
            .is_some_and(|(ends_at, _)| *ends_at <= now)
        {
            let Some((_, txn)) = self.ends.pop_first() else {
                break;
            };
            self.trees.remove(&txn);
            for jti in self.tokens.remove(&txn).unwrap_or_default() {
                self.lineages.remove(&jti);
            }
            dropped.push(txn);
        }
        dropped
    }

    /// The identity provider ended the session of these trees at `at`: each ends then, or
    /// at its own end if that is earlier, and nothing more is minted for it. A tree not on
    /// record is already gone.
    pub(super) fn end_session_trees(&mut self, txns: &[Txn], at: UnixMillis) -> usize {
        let mut ended = 0_usize;
        for txn in txns {
            let Some((tree, version, record)) = self.trees.get_mut(txn) else {
                continue;
            };
            if tree.ends_at() <= at {
                continue;
            }
            self.ends.remove(&(record.expires_at, txn.clone()));
            tree.end_session(at);
            record.expires_at = tree.ends_at();
            *version = Version(version.0.saturating_add(1));
            self.ends.insert((record.expires_at, txn.clone()));
            ended = ended.saturating_add(1);
        }
        ended
    }
}

/// What became of a dispatch intent offered to [`TokenService::register_durable_intent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentRegistration {
    /// The intent is held, and a mint for its operation is checked against it.
    Stored,
    /// The same record was already held, and no other was read for its operation. A reader
    /// that reads a record twice changes nothing.
    AlreadyHeld,
    /// The call's deadline has passed, so nothing may be minted for it. A reader that starts
    /// from the beginning of the log meets these. The intent is on record until one call
    /// window past its deadline, so that a second intent for its operation is refused; one
    /// first read later than that is not kept.
    Expired,
}

/// Why [`TransactionalStore::hold_intent`] did not take an intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IntentRefused {
    /// The operation has conflicting records or incompatible reader settings.
    Conflicting,
    /// The required number of witnesses is outside the WAL's quorum bounds.
    InvalidQuorum,
    /// The record's call window is one no enforcement point writes.
    OutsideCallWindow,
    /// As many intents are on record as the service keeps.
    Full,
}

impl IntentRefused {
    fn for_operation(self, operation: &OperationId) -> MintError {
        match self {
            Self::Conflicting => MintError::ConflictingIntent(operation.clone()),
            Self::OutsideCallWindow => MintError::IntentOutsideCallWindow(operation.clone()),
            Self::Full => MintError::TooManyIntents(operation.clone()),
            Self::InvalidQuorum => MintError::InvalidParameter("intent quorum"),
        }
    }
}

impl From<&Attested<DispatchIntent>> for OfferedIntent {
    fn from(intent: &Attested<DispatchIntent>) -> Self {
        let statement = intent.statement();
        Self {
            decision: IntentDecision {
                tool_pin: statement.tool_pin,
                idempotency_key_digest: statement.idempotency_key_digest,
                registry_version: statement.registry_version,
                policy_bundle_versions: statement.policy_bundle_versions.as_map().clone(),
            },
            intent: Intent {
                operation: statement.operation_id.clone(),
                txn: statement.txn.clone(),
                sub: statement.sub.clone(),
                actor: statement.actor.clone(),
                target: statement.target.clone(),
                request: statement.request_digest,
                high_impact: statement.high_impact,
                call_deadline: statement.call_deadline,
                approval: statement.approval_h,
            },
            backend: statement.backend.clone(),
            tool: statement.tool.clone(),
            record: intent.digest(),
            writer: Some(intent.writer().clone()),
            written_at: statement.time,
        }
    }
}

/// What became of a dispatch outcome offered to [`TokenService::register_durable_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeRegistration {
    /// The operation's reservations now stand as the outcome says. `counts` is whether they
    /// still count toward their running totals: a committed or unknown call counts, a
    /// rejected or unsent one is released.
    Applied {
        /// Whether the reservations still count.
        counts: bool,
    },
    /// The operation reserved nothing: its call was under no cumulative limit, or no token
    /// was minted for it.
    NoReservation,
    /// The outcome contradicts what is recorded for the operation. Nothing changed: the
    /// reservations count where either record says the call spent.
    Contradicted,
}

/// How much the service holds in memory: for an operator's gauge, and to show what is dropped.
///
/// A mint record is not held: each mint hands its record to the caller in
/// [`MintedToken::mint_record`], and the Receipt WAL is where it is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSize {
    /// Delegation trees: the live ones, and the ended ones not dropped yet.
    pub trees: usize,
    /// Lineage records, one for each token of those trees.
    pub lineages: usize,
    /// Dispatch intents on record, including provisional observations: those of calls
    /// whose deadline has not passed, those kept
    /// for one call window after it so that a second intent for their operation is refused,
    /// and those of operations that two records were read for, which are kept longer. At
    /// most [`MAX_INTENTS_ON_RECORD`].
    pub intents: usize,
    /// Pods bound to a tree or to a user. A binding is kept for the life of the process:
    /// dropping one would let a pod that held one tree's state serve another. The one
    /// exception is a pod bound to a tree whose root was withdrawn
    /// ([`TokenService::withdraw`]) before its token left the service, which held no state.
    pub pod_bindings: usize,
    /// Approval tickets held for redemption, redeemed ones included until room is needed
    /// ([`MAX_TICKETS_HELD`](crate::MAX_TICKETS_HELD)).
    pub approval_tickets: usize,
    /// Reservations against running totals that still count: each call under a cumulative
    /// limit reserves once under its user's total and once under its agent's, and a
    /// reservation is dropped when the call's outcome releases it
    /// ([`TokenService::register_durable_outcome`]). One that is never released is kept for
    /// the life of the process.
    pub reservations: usize,
    /// Identity-provider sessions on record: those with a live tree, and ended ones kept
    /// [`ENDED_SESSION_RETENTION`] past their end.
    pub sessions: usize,
}

impl TokenService {
    /// Check the original operation again after asynchronous storage work.
    /// A conflicting record invalidates the intent even if its mint started
    /// before the conflicting page arrived.
    #[must_use]
    pub fn cumulative_intent_current(&self, minted: &MintedToken, now: UnixMillis) -> bool {
        minted.cumulative_charge().is_some_and(|charge| {
            self.store
                .intent_for(&charge.operation_id)
                .is_some_and(|held| held.minted && held.intent.call_deadline > now)
        })
    }

    /// Discard a provisional local debit only after the shared writer has
    /// definitively declined this unpublished mint. Keep the operation spent
    /// and the tree charged. Never call this for timeouts, lost acknowledgements
    /// or Receipt WAL failures, where the shared debit might have committed.
    pub fn discard_declined_charge(&mut self, minted: &MintedToken) {
        let Some(charge) = minted.cumulative_charge() else {
            return;
        };
        let id = &charge.operation_id;
        let Some(reserved) = self.store.reserved_ops.get_mut(id) else {
            return;
        };
        let keys = &reserved.keys;
        // Both reservations must still be provisional. An attested outcome
        // received during the database wait takes precedence over cleanup.
        if keys.len() != 2
            || !keys.iter().all(|key| {
                self.store.totals.get(key).is_some_and(|(rows, _)| {
                    rows.iter()
                        .any(|r| r.operation == *id && r.standing == Standing::Reserved)
                })
            })
        {
            return;
        }
        for key in keys {
            if let Some((rows, version)) = self.store.totals.get_mut(key) {
                rows.retain(|r| r.operation != *id);
                *version = Version(version.0.saturating_add(1));
            }
        }
        reserved.finish();
    }

    /// Takes back a mint whose record could not be made durable, so that a token that was never
    /// handed out leaves nothing behind that would refuse the next honest request.
    ///
    /// A token goes out only after its record is on the Receipt WAL. When the record cannot be
    /// written the host refuses the request and drops the token, and the state the mint
    /// committed stays unless it is taken back: a root's tree, with the pod it bound to it,
    /// would refuse that pod's next root for the life of the process
    /// ([`MintError::StateIsolationViolation`]), and a renewal would refuse the next renewal of
    /// the token it replaced ([`MintError::TokenAlreadyRenewed`]).
    ///
    /// Only what can be taken back exactly is. A root and a renewal were secret until now, so no
    /// other mint can have been built on them, and they are taken back whole. An exchange is not
    /// ([`Withdrawn::Charged`]): it charged its tree, and may have reserved against a cumulative
    /// limit and marked its operation as minted, and other mints may have been admitted against
    /// that state since. That stands until the tree ends (`TD8`).
    ///
    /// `now` is the time of the call, for dropping a session left with no tree.
    ///
    /// The token must not have been handed to anyone. Withdrawing one that was removes its tree
    /// from under its holder and frees a pod that has held the tree's state.
    pub fn withdraw(&mut self, minted: &MintedToken, now: UnixMillis) -> Withdrawn {
        let txn = &minted.claims.txn;
        let jti = &minted.claims.jti;
        match &minted.takeback {
            Takeback::Exchange => Withdrawn::Charged,
            Takeback::Root { pod } => {
                // The tree of this root holds this token and no other: nothing was built on it.
                // A tree that holds more is not what the mint made.
                let only_this = self.store.tokens.get(txn).map(Vec::as_slice)
                    == Some(std::slice::from_ref(jti));
                if !only_this {
                    return Withdrawn::NotHeld;
                }
                self.store.drop_tree(txn);
                if let Some(key) = self.tree_sessions.remove(txn)
                    && let Some(session) = self.sessions.get_mut(&key)
                {
                    session.end_tree(txn);
                }
                // Checked again here, so that this rule does not rest on the mint alone: only a
                // pod bound to this tree is freed, and a pod bound to a user never is.
                if let Some(key) = pod
                    && self.pod_isolation.get(key) == Some(&PodBindingState::PerTxn(txn.clone()))
                    && let Some(state) = self.pod_isolation.remove(key)
                {
                    self.note_pod_binding(PodBindingChange::Released(PodBindingRecord::of(
                        key, &state,
                    )));
                }
                self.prune_sessions(now);
                Withdrawn::Root
            }
            Takeback::Renewal { replaced } => {
                let was_held = self.store.tokens.get_mut(txn).is_some_and(|tokens| {
                    let before = tokens.len();
                    tokens.retain(|token| token != jti);
                    tokens.len() != before
                });
                if !was_held {
                    return Withdrawn::NotHeld;
                }
                self.store.lineages.remove(jti);
                if let Some((_, meta)) = self.store.lineages.get_mut(replaced) {
                    meta.renewed = false;
                }
                // The tree's version stays where the renewal moved it: a version only moves
                // forward, and a mint that read the tree meanwhile reads again.
                if let Some((_, _, record)) = self.store.trees.get_mut(txn) {
                    record.calls_minted = record.calls_minted.saturating_sub(1);
                }
                Withdrawn::Renewal
            }
        }
    }

    /// Sets how many dispatch intents the service keeps on record at once, and says the
    /// count now in force: `capacity`, held to at least one and at most
    /// [`MAX_INTENTS_ON_RECORD`], which is what a new service keeps.
    ///
    /// For a deployment that gives the service less memory than the most intents would
    /// take. Nothing on record is dropped: under a lower count, new intents are refused
    /// with [`MintError::TooManyIntents`] until enough of the held ones have aged out.
    pub fn set_intent_capacity(&mut self, capacity: usize) -> usize {
        self.intent_capacity = capacity.clamp(1, MAX_INTENTS_ON_RECORD);
        self.intent_capacity
    }

    /// How much the service holds in memory.
    #[must_use]
    pub fn store_size(&self) -> StoreSize {
        StoreSize {
            trees: self.store.trees.len(),
            lineages: self.store.lineages.len(),
            intents: self.store.intents.len(),
            pod_bindings: self.pod_isolation.len(),
            reservations: self
                .store
                .totals
                .values()
                .map(|(reservations, _)| reservations.len())
                .sum(),
            sessions: self.sessions.len(),
            approval_tickets: self.approvals.held(),
        }
    }

    /// Looks up a [`TxnRecord`] by [`Txn`] (`RMP-031`). A tree that ended and was dropped is not
    /// found.
    #[must_use]
    pub fn txn_record(&self, txn: &Txn) -> Option<&TxnRecord> {
        self.store.trees.get(txn).map(|(_, _, r)| r)
    }

    /// Holds a dispatch intent read from the Receipt WAL, so that a mint for its operation is
    /// checked against it.
    ///
    /// Only an [`Attested`] statement is taken. One exists only as the result of
    /// [`VerifiedRecords::from_verified`](tatarus_wal::reconcile::VerifiedRecords::from_verified):
    /// its record verified under a certified node audit key, and the workload that signed it
    /// holds a grant to write dispatch intents. So a caller cannot pass an intent that nobody
    /// signed, or a struct it filled in itself. What the value proves is what its reader
    /// proved: the reader pins the trust roots and passes the grants, and this function
    /// trusts both. Build the reader once, from the deployment's configuration, with the
    /// grants the Receipt WAL replicas hold.
    ///
    /// **What reads the intent.** An exchange that names an operation
    /// ([`ExchangeRequest::operation_binding`]) reads it before anything is minted. The
    /// exchange is refused with [`CoreMintError::NoIntent`] when none is held, and with
    /// [`CoreMintError::IntentMismatch`] when the one held is for another tree, user, caller,
    /// target or request, was written as low impact without the exact signed internal read
    /// declaration, or has less than two seconds left to its call deadline (`F118-1`). The target is the resource, the Registry entry and
    /// the tool: the exchange names all three as the intent does, so the tool the revocation
    /// list is asked about is the tool the enforcement point decided on. The token expires
    /// no later than the call deadline. One token is minted for an operation: a second
    /// exchange that names it is refused with [`MintError::OperationAlreadyMinted`].
    ///
    /// **What does not.** An exchange that names no operation reads no intent, and neither
    /// does `renew`, which refuses a token minted for an operation. The intent's approval
    /// digest must be the `H` of the approval the exchange redeems, and absent when it
    /// redeems none: an intent written under an approval the exchange does not carry is
    /// refused with [`CoreMintError::IntentMismatch`] rather than minted for without it.
    ///
    /// **What is reserved against it.** Where the entry file puts the tool under a cumulative
    /// limit ([`MinimalBackendEntry::cumulative_limits`], `RMP-037`), the mint reads the
    /// amount from the canonical request the exchange carries, checks that the intent names
    /// those bytes, and reserves the amount under the user's and the agent's running totals
    /// in the commit that charges the tree, or refuses with [`CoreMintError::OverLimit`]. The
    /// outcome that closes the intent moves the reservation
    /// ([`TokenService::register_durable_outcome`]).
    ///
    /// **Which intent is held.** The first record read for an operation. The same record
    /// again changes nothing. Any other record for the operation is refused, also one that
    /// says the same under another key, and one whose call window no enforcement point
    /// writes: an operation has one intent record, as it does on a Receipt WAL replica.
    /// Once a second record has been read, no intent is given to a mint for the operation,
    /// and every record offered for it is refused, the first too: two records were written
    /// for one call, and the service cannot tell which of them is the call's. So a workload
    /// that may write intents can stop the mint for any operation it can name. A token
    /// minted before the second record was read is not taken back. It expires within sixty
    /// seconds, and by the call deadline.
    ///
    /// **How long it is held.** For [`MAX_INTENT_CALL_WINDOW`] after its call deadline, and
    /// one first read after its deadline is put on record for the rest of that time. So an
    /// intent for the operation that was written before the first one's deadline is never
    /// held, whenever it is read. An operation that two records were read for is kept for
    /// two call windows and [`MAX_STATEMENT_SKEW`] from the last time another record was
    /// offered for it, so a record that was refused is not taken later. The one exception
    /// is a record whose own time is further ahead of `now` than a Receipt WAL replica
    /// allows: once the operation has gone off the record and that time has come, it is
    /// taken. No replica stores such a record, so no reader offers it. An intent written
    /// after the first one's deadline, and first read after the first has gone off the
    /// record, is taken as a new intent: the service does not keep every operation for
    /// ever. A Receipt WAL replica does, and refuses it, and a reader reports two intents
    /// for one operation.
    ///
    /// **When the record is full.** An intent refused with [`MintError::TooManyIntents`]
    /// leaves no trace: it was not taken and is not remembered. Its reader stops there and
    /// offers the same record again, in order, once room has returned. A reader that went
    /// on to later records would let a second record for the operation be taken as the
    /// first. The count is for the whole service, not for each writer.
    ///
    /// `now` is this service's clock, taken as given. It decides when intents age out and
    /// which are too far ahead to take. A time ahead of the real one drops intents early, and
    /// with one dropped a second intent for its operation is taken as new; a time behind it
    /// refuses intents written since, and keeps a call's intent good for a mint after the
    /// call's deadline. Pass the clock the mints are given.
    ///
    /// # Errors
    /// - [`MintError::ConflictingIntent`] when another record is on record for the operation,
    ///   or two were read for it before. The one on record stays, so that a later intent
    ///   cannot take its place, and from then on none is given to a mint.
    /// - [`MintError::IntentOutsideCallWindow`] when no record is on record for the
    ///   operation and the intent's call deadline is not after its time or is more than
    ///   [`MAX_INTENT_CALL_WINDOW`] after it, or its time is more than
    ///   [`MAX_STATEMENT_SKEW`] ahead of `now`.
    /// - [`MintError::TooManyIntents`] when as many are on record as the service keeps
    ///   ([`TokenService::set_intent_capacity`]).
    pub fn register_durable_intent(
        &mut self,
        intent: &Attested<DispatchIntent>,
        now: UnixMillis,
    ) -> Result<IntentRegistration, MintError> {
        self.store
            .hold_intent(intent.into(), now, self.intent_capacity)
            .map_err(|error| error.for_operation(&intent.statement().operation_id))
    }

    /// Count one authenticated replica of the configured WAL. The caller pairs
    /// this identity with its own verified page and the fixed write quorum.
    /// Pending observations occupy normal intent capacity but grant no mint.
    pub(crate) fn register_replica_intent(
        &mut self,
        intent: &Attested<DispatchIntent>,
        now: UnixMillis,
        replica: &SpiffeId,
        quorum: usize,
    ) -> Result<Option<IntentRegistration>, MintError> {
        self.store
            .hold_observation(
                intent.into(),
                now,
                self.intent_capacity,
                Some((replica, quorum)),
            )
            .map_err(|error| error.for_operation(&intent.statement().operation_id))
    }

    /// Whether the verified feed has delivered this exact WAL record without
    /// a conflicting intent. The exchange still checks all fields, time and
    /// single use under the service lock before issuing a token.
    #[must_use]
    pub fn holds_intent(&self, operation: &OperationId, digest: Sha256Digest) -> bool {
        self.store
            .intent_for(operation)
            .is_some_and(|held| held.record == digest)
    }

    /// Records what became of a call under cumulative limits: the outcome that closed its
    /// dispatch intent moves the standing of the reservations its mint made
    /// ([`Standing::after`]), so that a call that was rejected or never sent stops counting
    /// toward its running totals, and one the backend confirmed counts for good (`RMP-037`).
    ///
    /// Only an [`Attested`] statement is taken, for the reason [`register_durable_intent`]
    /// gives: its reader verified the record and the writer's grant, which for an outcome is
    /// the enforcement point that dispatched the call or, for a person's decision, a
    /// resolver. A caller cannot release a reservation with a statement nobody signed.
    ///
    /// An outcome that contradicts what is recorded (a committed call reported rejected, a
    /// released one reported committed) changes nothing: the reservations stand as they
    /// were, and count where either record says the call spent. An outcome for an operation
    /// that reserved nothing changes nothing either. Repeating an outcome is idempotent.
    /// A mint made from a quorum of replicas also requires that quorum to settle.
    /// This single-reader method cannot move such a reservation.
    ///
    /// [`register_durable_intent`]: TokenService::register_durable_intent
    pub fn register_durable_outcome(
        &mut self,
        outcome: &Attested<DispatchOutcome>,
    ) -> OutcomeRegistration {
        self.store
            .observe_outcome(outcome.statement(), Some(outcome.writer()), None)
            .unwrap_or(OutcomeRegistration::Contradicted)
    }
}

impl TransactionalStore {
    pub(super) fn apply_outcome(
        &mut self,
        operation: &OperationId,
        outcome: Outcome,
    ) -> OutcomeRegistration {
        let Some(reserved) = self.reserved_ops.get_mut(operation) else {
            return OutcomeRegistration::NoReservation;
        };
        // Every reservation an operation made stands the same way: they are made together,
        // in one commit, and moved together here. The first found says where they stand; a
        // released one was dropped, so none found means the call spent nothing.
        let standing = reserved
            .keys
            .iter()
            .filter_map(|key| self.totals.get(key))
            .flat_map(|(reservations, _)| reservations.iter())
            .find(|reservation| reservation.operation == *operation)
            .map(|reservation| reservation.standing)
            .unwrap_or(Standing::Released);
        let Some(next) = standing.after(outcome) else {
            return OutcomeRegistration::Contradicted;
        };
        if matches!(next, Standing::Committed | Standing::Released) {
            reserved.finish();
        }
        for key in &reserved.keys {
            if let Some((reservations, _)) = self.totals.get_mut(key) {
                if next.counts() {
                    for reservation in reservations
                        .iter_mut()
                        .filter(|reservation| reservation.operation == *operation)
                    {
                        reservation.standing = next;
                    }
                } else {
                    reservations.retain(|reservation| reservation.operation != *operation);
                }
            }
        }
        OutcomeRegistration::Applied {
            counts: next.counts(),
        }
    }
}
