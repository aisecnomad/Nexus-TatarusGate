//! The Token Service's mint transaction (spec: gate 7, *Dispatch intents
//! and outcomes*, Delegation rule 11, "Limits are cumulative").
//!
//! Gate 7 ends in one transaction in the Token Service, which "verifies
//! approval signatures and the taint watermark, reserves cumulative limits
//! and mints the delegation token or call handle, all in one transaction".
//! [`MintLedger`] is the reference model of the records that transaction
//! reads and writes: approval tickets, running totals and the mint log. A
//! PostgreSQL implementation must give the same answers.
//!
//! [`MintLedger::mint`] checks, in this order:
//!
//! 1. The operation has not minted before. The mint log is keyed by
//!    operation id, so a sent call is never minted again by a retry.
//! 2. The tree is not revoked. The caller reads the revocation list inside
//!    the transaction.
//! 3. A recorded call has a durable dispatch intent for the same request:
//!    the same operation, tree, target, tool, tool pin, request digest,
//!    idempotency key, Registry entry version and policy bundle version. A
//!    call is recorded when the caller says it is high-impact, or when it
//!    presents or needs an approval, or spends against a limit. A log that
//!    cannot answer is a dependency failure.
//! 4. No open recorded operation of the tree toward the same target holds
//!    it (`tatarus_receipt::OpenOperations::check_mint`): one past its
//!    deadline with no final outcome, or one still open for the same tool
//!    and request shape.
//! 5. A presented approval is redeemed from its ticket
//!    (`tatarus_approval::Ticket::redeem_at_mint`). A call that needs an
//!    approval and presents none is refused.
//! 6. A cumulative limit, where the tenant has one on the tool, is reserved.
//!    The limit is the Token Service's own ([`MintLedger::set_limit`]), so
//!    a request never sets its own cap. A call to a limited tool that names
//!    no amount is refused: leaving the amount out cannot skip the limit.
//!
//! Then every change is applied together. A refusal changes nothing, with
//! one exception that rule 11 requires: an approval that does not match its
//! request voids its ticket.
//!
//! The intent receipt in the WAL holds the fields the specification lists
//! for an intent ([`DurableIntent`]). It holds no shape digest and no
//! deadline. Those come from the mint request and are kept with the open
//! operation, as the specification keeps them in the txn record. The
//! request digest already binds the durable record to the exact bytes, so
//! it covers the shape. The deadline is capped at the longest a token
//! lives ([`crate::MAX_TOKEN_LIFETIME_SECS`]): a caller that names a later
//! one cannot delay the hold that a call with no answer puts on its target.
//!
//! The amount is the calling Engine's word, read from the canonical request
//! it forwards (`tatarus_engine::SpendRule`), as the shape and the deadline
//! are. The request digest binds the durable intent to those bytes.
//!
//! Not here: the taint watermark, which decides `approval_required`
//! upstream ([`crate::ExchangeContext`]); and signing the token
//! ([`crate::exchange()`] and [`crate::mint()`]).

use std::collections::BTreeMap;

use tatarus_approval::{ApprovalError, MintRequest, Ticket};
use tatarus_crypto::Sha256Digest;
use tatarus_receipt::{DispatchIntent, Event, MintHold, OpenOperations, Outcome, ReceiptFields};
use thiserror::Error;

use crate::MAX_TOKEN_LIFETIME_SECS;
use crate::limits::{ClusterRole, LimitError, LimitRule, Reservation, RunningTotals};

/// The Receipt WAL could not say whether an intent is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentLogUnavailable;

/// A dispatch intent as the Receipt WAL holds it: the fields an intent
/// receipt carries (specification, *Intent*), and no others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableIntent {
    /// Operation id.
    pub op_id: String,
    /// Delegation tree.
    pub txn: String,
    /// Target audience.
    pub target: String,
    /// Tool name.
    pub tool_name: String,
    /// Tool pin in force, `sha256:`-prefixed.
    pub tool_pin: String,
    /// Digest of the canonical request to be forwarded, `sha256:`-prefixed.
    pub request_digest: String,
    /// Idempotency key, when the request has one.
    pub idempotency_key: Option<String>,
    /// Registry entry version the decision used.
    pub registry_entry_version: u64,
    /// Policy bundle version the decision used.
    pub bundle_version: u64,
    /// Revocation list sequence the node held.
    pub revocation_list_seq: u64,
}

impl DurableIntent {
    /// Reads an intent from the fields of a dispatch-intent receipt.
    ///
    /// The caller has verified the receipt's signature and its place in the
    /// chain; this only reads it. `None` when the receipt is not a dispatch
    /// intent or lacks a field an intent must have, which the mint treats
    /// as no intent.
    #[must_use]
    pub fn from_receipt(fields: &ReceiptFields) -> Option<Self> {
        if fields.event != Event::DispatchIntent {
            return None;
        }
        Some(Self {
            op_id: fields.op_id.clone()?,
            txn: fields.txn.clone()?,
            target: fields.target.clone()?,
            tool_name: fields.tool_name.clone()?,
            tool_pin: fields.tool_pin.clone()?,
            request_digest: fields.request_digest.clone()?,
            idempotency_key: fields.idempotency_key.clone(),
            registry_entry_version: fields.registry_entry_version?,
            bundle_version: fields.bundle_version?,
            revocation_list_seq: fields.revocation_list_seq?,
        })
    }
}

/// Read access to durable dispatch intents.
pub trait IntentLog {
    /// The durable intent recorded under an operation id, if any.
    ///
    /// # Errors
    /// [`IntentLogUnavailable`] when the log cannot answer. That is a
    /// dependency failure: it is never read as "no intent".
    fn durable_intent(&self, op_id: &str) -> Result<Option<DurableIntent>, IntentLogUnavailable>;
}

/// An approval presented with the call: the ticket it names and the `H`
/// the Engine computed.
#[derive(Debug, Clone, Copy)]
pub struct PresentedApproval<'a> {
    /// The ticket's nonce.
    pub ticket_nonce: &'a [u8; 32],
    /// The Engine's `H` over the request about to be sent.
    pub h: &'a Sha256Digest,
    /// The preview digest now, where the ticket was approved over one.
    pub preview_now: Option<&'a Sha256Digest>,
}

/// The amount a call spends, as the calling Engine read it from the request.
/// It names no limit: the ledger holds the tenant's limit on the tool.
#[derive(Debug, Clone, Copy)]
pub struct Spend<'a> {
    /// Amount in minor units.
    pub amount: u64,
    /// Currency.
    pub currency: &'a str,
    /// This cluster's role for the tenant.
    pub role: ClusterRole,
}

/// One mint asked of the Token Service.
#[derive(Debug, Clone, Copy)]
pub struct MintCall<'a> {
    /// The dispatch intent's operation id.
    pub op_id: &'a str,
    /// The tenant.
    pub tenant: &'a str,
    /// The agent's Registry identity.
    pub agent: &'a str,
    /// The end user.
    pub sub: &'a str,
    /// The actor chain, outermost first.
    pub actor_chain: &'a [String],
    /// The tree.
    pub txn: &'a str,
    /// The target audience.
    pub target: &'a str,
    /// The tool.
    pub tool_name: &'a str,
    /// The tool pin in force.
    pub tool_pin: &'a Sha256Digest,
    /// The request's shape digest.
    pub shape_digest: &'a Sha256Digest,
    /// The digest of the canonical request about to be forwarded.
    pub request_digest: &'a Sha256Digest,
    /// The request's idempotency key.
    pub idempotency_key: Option<&'a str>,
    /// The Registry entry version the decision used.
    pub registry_entry_version: u64,
    /// The policy bundle version the decision used.
    pub policy_bundle_version: &'a str,
    /// The call's deadline, unix milliseconds.
    pub deadline_ms: u64,
    /// The call is high-impact.
    pub high_impact: bool,
    /// The Token Service has determined this mint needs an approval.
    pub approval_required: bool,
    /// The approval presented, if any.
    pub approval: Option<PresentedApproval<'a>>,
    /// The amount the call spends, if the Engine read one.
    pub spend: Option<Spend<'a>>,
    /// The revocation list, read in this transaction, names the tree, its
    /// user, the caller or the target.
    pub revoked: bool,
}

impl MintCall<'_> {
    /// Whether this call must have a durable intent before it mints.
    #[must_use]
    pub fn recorded(&self) -> bool {
        self.high_impact
            || self.approval_required
            || self.approval.is_some()
            || self.spend.is_some()
    }
}

/// What a mint grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintGrant {
    /// The verified `H` to write into the token, when an approval was
    /// redeemed.
    pub approval: Option<Sha256Digest>,
    /// Who approved, as (rule id, approver), for the receipt.
    pub approvals: Vec<(String, String)>,
}

/// Why a mint did not happen.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MintRefusal {
    /// The operation id has already minted.
    #[error("operation already minted")]
    AlreadyMinted,
    /// The tree, its user, the caller or the target is revoked.
    #[error("revoked")]
    Revoked,
    /// A recorded call has no durable intent.
    #[error("no durable dispatch intent")]
    NoIntent,
    /// The durable intent describes a different request.
    #[error("dispatch intent does not match the request")]
    IntentMismatch,
    /// An open operation of the tree toward this target holds the call.
    #[error("held by an open operation toward this target")]
    Held(MintHold),
    /// The call needs an approval and presented none.
    #[error("approval required")]
    ApprovalRequired,
    /// No ticket has the presented nonce.
    #[error("unknown approval ticket")]
    UnknownTicket,
    /// The ticket refused the redemption.
    #[error("approval refused")]
    Approval(ApprovalError),
    /// The tenant has a cumulative limit on the tool, and the call names no
    /// amount.
    #[error("amount required by a cumulative limit")]
    SpendRequired,
    /// The cumulative limit refused the reservation.
    #[error("cumulative limit")]
    Limit(LimitError),
    /// No running totals are open for the tenant on this cluster.
    #[error("running totals unavailable")]
    TotalsUnavailable,
    /// The Receipt WAL could not answer.
    #[error("intent log unavailable")]
    IntentLogUnavailable,
}

impl MintRefusal {
    /// Whether this is a dependency failure (503) rather than a refusal.
    #[must_use]
    pub fn is_dependency(&self) -> bool {
        match self {
            Self::IntentLogUnavailable | Self::TotalsUnavailable => true,
            Self::Limit(e) => e.is_dependency(),
            _ => false,
        }
    }
}

/// Why an outcome could not be recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SettleError {
    /// Nothing was minted under the operation id.
    #[error("unknown operation")]
    UnknownOp,
    /// The outcome contradicts the recorded one.
    #[error("outcome conflicts with the recorded outcome")]
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MintRecord {
    recorded: bool,
    reserved_for: Option<String>,
    outcome: Option<Outcome>,
}

/// The Token Service's records for the mint transaction.
#[derive(Debug, Clone, Default)]
pub struct MintLedger {
    tickets: BTreeMap<[u8; 32], Ticket>,
    limits: BTreeMap<(String, String), LimitRule>,
    totals: BTreeMap<String, RunningTotals>,
    log: BTreeMap<String, MintRecord>,
    open: OpenOperations,
}

impl MintLedger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a ticket under its nonce. A nonce is used once: an existing
    /// ticket is never replaced.
    ///
    /// # Errors
    /// [`ApprovalError::Invalid`] when a ticket with that nonce exists.
    pub fn register_ticket(&mut self, ticket: Ticket) -> Result<(), ApprovalError> {
        let nonce = ticket.spec().subject.ticket_nonce;
        if self.tickets.contains_key(&nonce) {
            return Err(ApprovalError::Invalid("ticket nonce already registered"));
        }
        self.tickets.insert(nonce, ticket);
        Ok(())
    }

    /// A stored ticket, to record approvals against it.
    pub fn ticket_mut(&mut self, nonce: &[u8; 32]) -> Option<&mut Ticket> {
        self.tickets.get_mut(nonce)
    }

    /// Sets the tenant's cumulative limit on a tool, from policy. Every mint
    /// of that tool for that tenant must then name an amount.
    pub fn set_limit(&mut self, tenant: &str, tool_name: &str, rule: LimitRule) {
        self.limits
            .insert((tenant.to_owned(), tool_name.to_owned()), rule);
    }

    /// The tenant's cumulative limit on a tool.
    #[must_use]
    pub fn limit(&self, tenant: &str, tool_name: &str) -> Option<&LimitRule> {
        self.limits.get(&(tenant.to_owned(), tool_name.to_owned()))
    }

    /// Opens the running totals a tenant's limits are reserved against on
    /// this cluster. Without them, a call that spends against a limit is a
    /// dependency failure.
    pub fn open_totals(&mut self, tenant: &str, totals: RunningTotals) {
        self.totals.insert(tenant.to_owned(), totals);
    }

    /// The running totals of a tenant.
    #[must_use]
    pub fn totals(&self, tenant: &str) -> Option<&RunningTotals> {
        self.totals.get(tenant)
    }

    /// The mint transaction. See the module documentation for the order of
    /// checks.
    ///
    /// # Errors
    /// [`MintRefusal`]. [`MintRefusal::is_dependency`] separates outages
    /// from refusals.
    pub fn mint(
        &mut self,
        call: &MintCall<'_>,
        intents: &dyn IntentLog,
        still_valid: &dyn Fn(&str) -> bool,
        now_ms: u64,
    ) -> Result<MintGrant, MintRefusal> {
        if self.log.contains_key(call.op_id) {
            return Err(MintRefusal::AlreadyMinted);
        }
        if call.revoked {
            return Err(MintRefusal::Revoked);
        }
        let recorded = call.recorded();
        let mut opened: Option<DispatchIntent> = None;
        if recorded {
            let durable = intents
                .durable_intent(call.op_id)
                .map_err(|IntentLogUnavailable| MintRefusal::IntentLogUnavailable)?
                .ok_or(MintRefusal::NoIntent)?;
            let matches = durable.op_id == call.op_id
                && durable.txn == call.txn
                && durable.target == call.target
                && durable.tool_name == call.tool_name
                && durable.tool_pin == call.tool_pin.prefixed()
                && durable.request_digest == call.request_digest.prefixed()
                && durable.idempotency_key.as_deref() == call.idempotency_key
                && durable.registry_entry_version == call.registry_entry_version
                && durable.bundle_version.to_string() == call.policy_bundle_version;
            if !matches {
                return Err(MintRefusal::IntentMismatch);
            }
            let shape = call.shape_digest.prefixed();
            self.open
                .check_mint(call.txn, call.target, call.tool_name, &shape, None, now_ms)
                .map_err(MintRefusal::Held)?;
            // The open operation keeps what the WAL does not: the shape, and
            // a deadline no later than the token minted for the call can
            // live.
            let latest = now_ms.saturating_add(MAX_TOKEN_LIFETIME_SECS.saturating_mul(1000));
            opened = Some(DispatchIntent {
                op_id: durable.op_id,
                txn: durable.txn,
                target: durable.target,
                tool_name: durable.tool_name,
                tool_pin: durable.tool_pin,
                request_digest: durable.request_digest,
                shape_digest: shape,
                idempotency_key: durable.idempotency_key,
                registry_entry_version: durable.registry_entry_version,
                bundle_version: durable.bundle_version,
                revocation_list_seq: durable.revocation_list_seq,
                deadline_ms: call.deadline_ms.min(latest),
            });
        }

        // Approval (rule 11), on a copy of the ticket: it is written back
        // only if the whole transaction commits, or if the ticket was voided.
        let mut redeemed: Option<([u8; 32], Ticket, MintGrant)> = None;
        match call.approval {
            Some(presented) => {
                let mut ticket = self
                    .tickets
                    .get(presented.ticket_nonce)
                    .cloned()
                    .ok_or(MintRefusal::UnknownTicket)?;
                let request = MintRequest {
                    presented_h: presented.h,
                    tool_name: call.tool_name,
                    tool_pin: call.tool_pin,
                    shape_digest: call.shape_digest,
                    idempotency_key: call.idempotency_key,
                    target: call.target,
                    sub: call.sub,
                    actor_chain: call.actor_chain,
                    txn: call.txn,
                    policy_bundle_version: call.policy_bundle_version,
                };
                match ticket.redeem_at_mint(&request, presented.preview_now, still_valid, now_ms) {
                    Ok(r) => {
                        let grant = MintGrant {
                            approval: Some(r.h),
                            approvals: r.approvals,
                        };
                        redeemed = Some((*presented.ticket_nonce, ticket, grant));
                    }
                    Err(e) => {
                        if e == ApprovalError::Voided {
                            self.tickets.insert(*presented.ticket_nonce, ticket);
                        }
                        return Err(MintRefusal::Approval(e));
                    }
                }
            }
            None if call.approval_required => return Err(MintRefusal::ApprovalRequired),
            None => {}
        }

        // Cumulative limit, on a copy of the tenant's totals. A tool with no
        // limit for this tenant reserves nothing, whatever amount it names.
        let mut reserved: Option<RunningTotals> = None;
        let limit = self.limit(call.tenant, call.tool_name);
        if let Some(rule) = limit {
            let spend = call.spend.ok_or(MintRefusal::SpendRequired)?;
            let mut totals = self
                .totals
                .get(call.tenant)
                .cloned()
                .ok_or(MintRefusal::TotalsUnavailable)?;
            totals
                .reserve(
                    rule,
                    spend.role,
                    &Reservation {
                        op_id: call.op_id,
                        tenant: call.tenant,
                        user: call.sub,
                        agent: call.agent,
                        amount: spend.amount,
                        currency: spend.currency,
                    },
                    now_ms,
                )
                .map_err(MintRefusal::Limit)?;
            reserved = Some(totals);
        }

        // Commit.
        let grant = match redeemed {
            Some((nonce, ticket, grant)) => {
                self.tickets.insert(nonce, ticket);
                grant
            }
            None => MintGrant {
                approval: None,
                approvals: Vec::new(),
            },
        };
        let reserved_for = reserved.map(|totals| {
            self.totals.insert(call.tenant.to_owned(), totals);
            call.tenant.to_owned()
        });
        if let Some(intent) = opened {
            self.open.open(intent);
        }
        self.log.insert(
            call.op_id.to_owned(),
            MintRecord {
                recorded,
                reserved_for,
                outcome: None,
            },
        );
        Ok(grant)
    }

    /// Records the outcome that closed an operation's dispatch intent. It
    /// releases or keeps the operation's reservation to match, and closes
    /// the open operation that holds later mints toward its target.
    ///
    /// # Errors
    /// [`SettleError`]. On an error nothing changes.
    pub fn settle(&mut self, op_id: &str, outcome: Outcome) -> Result<(), SettleError> {
        let record = self.log.get(op_id).ok_or(SettleError::UnknownOp)?;
        // Once recorded, an outcome may be repeated, and an unknown one may
        // be resolved to committed or rejected. Nothing else changes it: a
        // committed action is never reported as failed, and a call that was
        // sent is never "not sent".
        let still_open = matches!(record.outcome, None | Some(Outcome::Unknown));
        let allowed = match record.outcome {
            None => true,
            Some(Outcome::Unknown) => outcome != Outcome::NotSent,
            Some(previous) => previous == outcome,
        };
        if !allowed {
            return Err(SettleError::Conflict);
        }
        // Apply to copies, then commit both or neither.
        let mut totals = match &record.reserved_for {
            Some(tenant) => {
                let mut t = self
                    .totals
                    .get(tenant)
                    .cloned()
                    .ok_or(SettleError::Conflict)?;
                t.settle(op_id, outcome)
                    .map_err(|_| SettleError::Conflict)?;
                Some((tenant.clone(), t))
            }
            None => None,
        };
        let mut open = None;
        if record.recorded && still_open {
            let mut o = self.open.clone();
            o.record(op_id, outcome)
                .map_err(|_| SettleError::Conflict)?;
            open = Some(o);
        }
        if let Some((tenant, t)) = totals.take() {
            self.totals.insert(tenant, t);
        }
        if let Some(o) = open {
            self.open = o;
        }
        if let Some(record) = self.log.get_mut(op_id) {
            record.outcome = Some(outcome);
        }
        Ok(())
    }
}
