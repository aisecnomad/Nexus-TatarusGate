//! The deep path as one flow: inline and hold modes over the capacity
//! scheduler and the pending-ticket store (`INS-170..186`).
//!
//! The router decides that a call needs an audit, the scheduler decides
//! whether the audit can run, the auditor answers or does not, and the
//! ticket store carries a verdict that arrives after its call was sent away.
//! [`DeepPathService`] is the one place those meet. It holds every audit
//! from the moment its call arrives until the call or its ticket has an
//! answer, and it is the only thing that turns an auditor's reply into what
//! happens to the call.
//!
//! It opens no socket and runs no model. The auditor is behind a port made
//! of values: the service hands the transport an [`Effect::Audit`] with the
//! structured view to send, and the transport reports the raw reply with
//! [`DeepPathService::verdict`] or the failure with
//! [`DeepPathService::failed`]. Every timestamp is the caller's.
//!
//! # What it keeps
//!
//! - **An auditor's reply can only restrict.** A reply is parsed by
//!   [`AuditorResponse::parse_fail_closed`], so anything that is not one of
//!   the three verdicts is `unsure`. No reply and no failure of the auditor
//!   lets a call through unaudited: a call that waits is answered with a
//!   verdict, a pending ticket, the shed outcome (tree tainted) or the outage
//!   outcome (approval or `503`).
//! - **A high-impact call is never answered with a pass it did not earn.**
//!   The only [`InspectionAction::Pass`] this
//!   service gives a high-impact call is an `aligned` verdict from an audit
//!   that ran for that call.
//! - **A reply counts once, and only while its audit runs.** A reply for an
//!   audit that was shed, timed out, lost its slot or already answered is
//!   ignored. A late or replayed reply cannot answer a call a second time or
//!   resolve a ticket it does not belong to.
//! - **A ticket holds the request that was audited.** The call's request
//!   digest is taken when the audit begins. A ticket is minted for that
//!   audit's transaction and only over bytes with that digest, so the bytes a
//!   redeemed ticket runs are the bytes of the call the verdict was about.
//! - **What it holds is bounded.** The views held for audits in flight and
//!   queued are bounded in total, as the scheduler bounds their number.
//!
//! # What this module does not do
//!
//! It does not write taint, mint an approval or send a `503`: it says which
//! of those the caller must do. It does not sample low-risk traffic off the
//! request path (`INS-139`).
//!
//! # Content with no action
//!
//! A tool result or a retrieved document whose fast-path score is uncertain
//! has no action to judge (`INS-162`). [`DeepPathService::begin_content`]
//! queues it for the larger content classifier under the uncertain-band
//! reason, always inline: there is no call to retry, so there is no ticket.
//! The transport gets an [`Effect::Classify`] with the item's digest and
//! reports the raw reply with [`DeepPathService::content_verdict`]. The
//! result can only block the item or raise taint (`INS-163`); see
//! [`ContentVerdict`] for the readings where `INS-Q18` leaves the classifier's
//! failure behaviour open.

use std::collections::BTreeMap;

use serde::Deserialize;
use tatarus_core::{Clock, Reason, Sha256Digest, TaintFlags, TicketId, Txn, UnixMillis};
use tatarus_crypto::sha256;
use thiserror::Error;

use crate::capacity::{
    Admission, AuditId, AuditReason, CapacityConfig, CapacityConfigError, CapacityEvent,
    DeepPathCapacity,
};
use crate::fast_path::InspectionAction;
use crate::router::{
    AuditVerdict, AuditorPreparation, AuditorResponse, AuditorView, DeepPathMode, DeepPathOutcome,
    EscalationTrigger, PendingAuditTicket, PendingAuditTicketStore, PendingTicketState,
    RetryPolicyCheck, RouterError, TicketRedemption, apply_audit_verdict, handle_deep_path_outage,
    handle_inline_timeout_or_shed,
};

/// Default bound on the bytes of auditor views the service holds at once.
pub const DEFAULT_MAX_HELD_VIEW_BYTES: usize = 64 * 1024 * 1024;

/// Default bound on the bytes of one auditor view.
pub const DEFAULT_MAX_AUDITOR_VIEW_BYTES: usize = 256 * 1024;

/// What the caller knows of the approver group for a high-impact call the
/// deep path cannot audit (`INS-184`, `INS-185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApproverState {
    /// An approver group is configured for the route.
    pub configured: bool,
    /// The group's queue is under its limit.
    pub queue_has_room: bool,
}

impl ApproverState {
    /// No approver: a high-impact call the deep path cannot audit gets
    /// `503`.
    pub const NONE: Self = Self {
        configured: false,
        queue_has_room: false,
    };
}

/// One call the router sent to the deep path.
#[derive(Debug, Clone)]
pub struct AuditCall {
    /// The authenticated tenant of the call. It is the unit of fairness.
    pub tenant: String,
    /// The delegation tree of the call.
    pub txn: Txn,
    /// The router's triggers
    /// ([`RoutingDecision::EscalateToDeepPath`](crate::RoutingDecision::EscalateToDeepPath)).
    pub triggers: Vec<EscalationTrigger>,
    /// The route's deadline mode. A high-impact call is held whatever it
    /// says.
    pub route_mode: DeepPathMode,
    /// The view for the auditor, or the rule that makes the verdict `unsure`
    /// without one ([`prepare_auditor_view`](crate::prepare_auditor_view)).
    pub preparation: AuditorPreparation,
    /// SHA-256 of the call's canonical request bytes. A pending ticket for
    /// this call is minted only over bytes with this digest.
    pub request_digest: Sha256Digest,
}

/// A tool result or a retrieved document for the larger content classifier
/// (`INS-162`).
///
/// The service holds the item's digest, never its bytes: the transport keeps
/// the item and sends it to the classifier when told to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentItem {
    /// The authenticated tenant of the tree. It is the unit of fairness.
    pub tenant: String,
    /// The delegation tree the item arrived in.
    pub txn: Txn,
    /// SHA-256 of the item as the fast path scanned it.
    pub digest: Sha256Digest,
}

/// What the larger content classifier found in an item (`INS-163`).
///
/// No value releases more than the item had: `Clean` leaves the item and the
/// tree as they were, and the other two only restrict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentVerdict {
    /// Nothing found. The item is released as it would have been.
    Clean,
    /// Something doubtful. The item is released and the tree's taint is
    /// raised.
    Suspicious,
    /// An attack. The item is blocked and the tree's taint is raised.
    Malicious,
}

impl ContentVerdict {
    /// Reads a classifier's raw reply, `{"verdict": "clean"}` with
    /// `suspicious` or `malicious` as the other values.
    ///
    /// Anything else is [`ContentVerdict::Malicious`]. The classifier reads
    /// content an attacker wrote, so a reply bent out of shape must not be
    /// worth more to the attacker than the verdict it replaced.
    #[must_use]
    pub fn parse_fail_closed(raw_json: &str) -> Self {
        const MAX_CLASSIFIER_RAW_JSON_BYTES: usize = 1_024;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            verdict: ContentVerdict,
        }

        let limits = tatarus_canon::Limits {
            max_bytes: MAX_CLASSIFIER_RAW_JSON_BYTES,
            ..tatarus_canon::Limits::DEFAULT
        };
        if tatarus_canon::parse(raw_json.as_bytes(), &limits).is_err() {
            return Self::Malicious;
        }
        serde_json::from_str::<Wire>(raw_json).map_or(Self::Malicious, |wire| wire.verdict)
    }

    /// What happens to the item and its tree.
    #[must_use]
    pub const fn outcome(self) -> DeepPathOutcome {
        const UNTRUSTED: TaintFlags = TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        };
        match self {
            Self::Clean => DeepPathOutcome {
                action: InspectionAction::Pass,
                reason: None,
                taint_delta: TaintFlags::CLEAN,
            },
            Self::Suspicious => DeepPathOutcome {
                action: InspectionAction::TaintOnly,
                reason: None,
                taint_delta: UNTRUSTED,
            },
            Self::Malicious => DeepPathOutcome {
                action: InspectionAction::Block,
                reason: Some(Reason::InspectionBlocked),
                taint_delta: UNTRUSTED,
            },
        }
    }
}

/// Where a call stands after [`DeepPathService::begin`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the call is answered, waits or is pending"]
pub enum CallState {
    /// The call has its answer now.
    Answered(DeepPathOutcome),
    /// The call waits for its audit. An [`Effect::Answer`] or an
    /// [`Effect::Pending`] for this audit follows.
    Waiting(AuditId),
    /// The call is to be answered `audit_pending` now: mint its ticket with
    /// [`DeepPathService::issue_ticket`] (`INS-206`).
    Pending(AuditId),
}

/// Something the transport must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Send this view to the auditor. Report its reply with
    /// [`DeepPathService::verdict`] or its failure with
    /// [`DeepPathService::failed`].
    Audit {
        /// The audit.
        audit: AuditId,
        /// What the auditor is shown.
        view: AuditorView,
    },
    /// Send the item with this digest to the larger content classifier.
    /// Report its reply with [`DeepPathService::content_verdict`] or its
    /// failure with [`DeepPathService::failed`].
    Classify {
        /// The audit.
        audit: AuditId,
        /// The item's digest, as given to
        /// [`DeepPathService::begin_content`].
        item: Sha256Digest,
    },
    /// Stop this audit at the auditor or the classifier. Its reply is no
    /// longer wanted and would be ignored.
    Stop(AuditId),
    /// Answer the call that waits on this audit.
    Answer {
        /// The audit.
        audit: AuditId,
        /// What happens to the call. Its taint is to be written to the
        /// call's tree.
        outcome: DeepPathOutcome,
    },
    /// The hold deadline passed: answer the call that waits on this audit
    /// `audit_pending`, with a ticket from
    /// [`DeepPathService::issue_ticket`]. The audit goes on.
    Pending(AuditId),
    /// A ticket has its verdict. `taint` is to be written to the tree.
    TicketResolved {
        /// The ticket.
        ticket: TicketId,
        /// The tree the ticket belongs to.
        txn: Txn,
        /// The ticket's state now.
        state: PendingTicketState,
        /// Taint the verdict raises on the tree.
        taint: TaintFlags,
    },
    /// The audit behind this ticket ended with no verdict and no approver
    /// could take it. The ticket stays pending until it expires and is never
    /// redeemable.
    TicketStranded {
        /// The ticket.
        ticket: TicketId,
        /// The tree the ticket belongs to.
        txn: Txn,
    },
}

/// The result of [`DeepPathService::begin`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the call's state and the effects must both be acted on"]
pub struct Begun {
    /// Where the new call stands.
    pub call: CallState,
    /// What its arrival did to other audits, and the audit to send if this
    /// one runs now.
    pub effects: Vec<Effect>,
}

/// The result of [`DeepPathService::issue_ticket`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the call is answered with the ticket or with the outcome"]
pub enum TicketAnswer {
    /// The ticket is stored. Answer the call `audit_pending` with it.
    Issued(TicketId),
    /// The store would not take the ticket. The audit is withdrawn and the
    /// call is answered as a deep-path outage.
    Refused {
        /// What happens to the call.
        outcome: DeepPathOutcome,
        /// Why the store refused.
        cause: RouterError,
        /// What withdrawing the audit did.
        effects: Vec<Effect>,
    },
}

/// Why a ticket was not issued and nothing changed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IssueError {
    /// The audit is not waiting for a ticket: it is unknown, already has a
    /// ticket, or its call was never told it is pending.
    #[error("the audit is not waiting for a ticket")]
    NotPending,
    /// The bytes are not those of the call the audit began for.
    #[error("the request bytes are not the ones the audit began for")]
    OtherRequest,
    /// The ticket could not be minted from these bytes.
    #[error("the ticket could not be minted: {0}")]
    Mint(RouterError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CallPhase {
    /// The call waits for the verdict.
    Waiting,
    /// The call is to be answered pending and has no ticket yet.
    AwaitingTicket,
    /// The call was answered pending with this ticket.
    Ticketed(TicketId),
}

/// What an audit works on.
#[derive(Debug)]
enum Work {
    /// An action, shown to the auditor as this view. A ticket for the call
    /// is minted only over bytes with this digest.
    Action {
        view: AuditorView,
        request_digest: Sha256Digest,
    },
    /// A content item with this digest, for the larger classifier.
    Content { item: Sha256Digest },
}

impl Work {
    /// The effect that starts this work at the transport.
    fn start(&self, audit: AuditId) -> Effect {
        match self {
            Self::Action { view, .. } => Effect::Audit {
                audit,
                view: view.clone(),
            },
            Self::Content { item } => Effect::Classify { audit, item: *item },
        }
    }
}

#[derive(Debug)]
struct Held {
    txn: Txn,
    high_impact: bool,
    work: Work,
    view_bytes: usize,
    phase: CallPhase,
    /// The transport has been told to run this audit and not to stop it.
    running: bool,
}

#[derive(Debug)]
struct At(UnixMillis);

impl Clock for At {
    fn now(&self) -> UnixMillis {
        self.0
    }
}

/// The deep path's state from a call's arrival to its answer.
///
/// See the [module documentation](self).
#[derive(Debug)]
pub struct DeepPathService {
    capacity: DeepPathCapacity,
    tickets: PendingAuditTicketStore,
    held: BTreeMap<AuditId, Held>,
    held_view_bytes: usize,
    max_view_bytes: usize,
    max_held_view_bytes: usize,
}

impl DeepPathService {
    /// A service with no audit held.
    ///
    /// # Errors
    /// Returns the [`CapacityConfigError`] of a configuration the scheduler
    /// refuses.
    pub fn new(
        capacity: CapacityConfig,
        tickets: PendingAuditTicketStore,
    ) -> Result<Self, CapacityConfigError> {
        Ok(Self {
            capacity: DeepPathCapacity::new(capacity)?,
            tickets,
            held: BTreeMap::new(),
            held_view_bytes: 0,
            max_view_bytes: DEFAULT_MAX_AUDITOR_VIEW_BYTES,
            max_held_view_bytes: DEFAULT_MAX_HELD_VIEW_BYTES,
        })
    }

    /// Sets the bound on one view and on all views held. A view over the
    /// first is answered `unsure`. A call that would pass the second is
    /// turned away as if the queue were full.
    #[must_use]
    pub const fn with_view_limits(mut self, max_view_bytes: usize, max_held_bytes: usize) -> Self {
        self.max_view_bytes = max_view_bytes;
        self.max_held_view_bytes = max_held_bytes;
        self
    }

    /// The scheduler, to read its counters.
    #[must_use]
    pub const fn capacity(&self) -> &DeepPathCapacity {
        &self.capacity
    }

    /// The ticket store, to read it.
    #[must_use]
    pub const fn tickets(&self) -> &PendingAuditTicketStore {
        &self.tickets
    }

    /// Audits held, running or queued.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Bytes of auditor views held.
    #[must_use]
    pub const fn held_view_bytes(&self) -> usize {
        self.held_view_bytes
    }

    /// Takes a call the router sent to the deep path.
    pub fn begin(&mut self, now: UnixMillis, call: AuditCall, approver: ApproverState) -> Begun {
        let answered = |outcome| Begun {
            call: CallState::Answered(outcome),
            effects: Vec::new(),
        };
        let Some(reason) = AuditReason::from_triggers(&call.triggers) else {
            // The router escalated nothing. There is nothing to audit and
            // nothing this service adds.
            return answered(DeepPathOutcome {
                action: InspectionAction::Pass,
                reason: None,
                taint_delta: TaintFlags::CLEAN,
            });
        };
        let high_impact = !reason.can_be_shed();
        let view = match call.preparation {
            AuditorPreparation::Ready(view) => view,
            // A deterministic rule already made the verdict `unsure`
            // (`INS-145`, `INS-149`, `INS-152`). No slot is spent on it.
            AuditorPreparation::ForcedUnsure { .. } => {
                return answered(apply_audit_verdict(AuditVerdict::Unsure));
            }
        };
        let view_bytes = view_bytes(&view);
        if view_bytes > self.max_view_bytes {
            // A view too large to hold cannot be audited. That is not a
            // reason to let the call through: a person decides.
            return answered(apply_audit_verdict(AuditVerdict::Unsure));
        }
        if self.held_view_bytes.saturating_add(view_bytes) > self.max_held_view_bytes {
            return answered(Self::turned_away(high_impact, approver));
        }

        let submitted = self
            .capacity
            .submit(now, &call.tenant, reason, call.route_mode);
        let mut effects = Vec::new();
        self.apply(now, submitted.events, approver, &mut effects);
        let (audit, phase, running) = match submitted.admission {
            Admission::Run(audit) => (audit, CallPhase::Waiting, true),
            Admission::Wait(audit) => (audit, CallPhase::Waiting, false),
            Admission::PendingNow(audit) => (audit, CallPhase::AwaitingTicket, false),
            Admission::Shed(_) | Admission::Refused(_) => {
                return Begun {
                    call: CallState::Answered(Self::turned_away(high_impact, approver)),
                    effects,
                };
            }
        };
        let work = Work::Action {
            view,
            request_digest: call.request_digest,
        };
        if running {
            effects.push(work.start(audit));
        }
        let call_state = if phase == CallPhase::AwaitingTicket {
            CallState::Pending(audit)
        } else {
            CallState::Waiting(audit)
        };
        self.held_view_bytes = self.held_view_bytes.saturating_add(view_bytes);
        self.held.insert(
            audit,
            Held {
                txn: call.txn,
                high_impact,
                work,
                view_bytes,
                phase,
                running,
            },
        );
        Begun {
            call: call_state,
            effects,
        }
    }

    /// Takes a tool result or a retrieved document whose fast-path score is
    /// uncertain (`INS-162`).
    ///
    /// The item is classified inline or not at all. The answer is a
    /// [`CallState::Answered`] with the shed outcome (item released, tree
    /// tainted) when there is no room, or a [`CallState::Waiting`] whose
    /// [`Effect::Answer`] follows.
    pub fn begin_content(
        &mut self,
        now: UnixMillis,
        item: ContentItem,
        approver: ApproverState,
    ) -> Begun {
        let submitted = self.capacity.submit(
            now,
            &item.tenant,
            AuditReason::UncertainBand,
            DeepPathMode::Inline,
        );
        let mut effects = Vec::new();
        self.apply(now, submitted.events, approver, &mut effects);
        let (audit, running) = match submitted.admission {
            Admission::Run(audit) => (audit, true),
            Admission::Wait(audit) => (audit, false),
            Admission::PendingNow(audit) => {
                // An inline submission is never pending. If the scheduler
                // said so, the item has no ticket to wait behind: give the
                // place back and answer as shed.
                if let Ok(released) = self.capacity.cancel(now, audit) {
                    self.apply(now, released.events, approver, &mut effects);
                }
                return Begun {
                    call: CallState::Answered(handle_inline_timeout_or_shed()),
                    effects,
                };
            }
            Admission::Shed(_) | Admission::Refused(_) => {
                return Begun {
                    call: CallState::Answered(handle_inline_timeout_or_shed()),
                    effects,
                };
            }
        };
        let work = Work::Content { item: item.digest };
        if running {
            effects.push(work.start(audit));
        }
        self.held.insert(
            audit,
            Held {
                txn: item.txn,
                high_impact: false,
                work,
                view_bytes: 0,
                phase: CallPhase::Waiting,
                running,
            },
        );
        Begun {
            call: CallState::Waiting(audit),
            effects,
        }
    }

    /// Takes the larger classifier's raw reply for a running content item
    /// (`INS-163`).
    ///
    /// A reply for an audit that is not running, or that is an action audit,
    /// is ignored.
    pub fn content_verdict(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        raw_reply: &str,
        approver: ApproverState,
    ) -> Vec<Effect> {
        if !self
            .held
            .get(&audit)
            .is_some_and(|held| held.running && matches!(held.work, Work::Content { .. }))
        {
            return Vec::new();
        }
        let Ok(released) = self.capacity.complete(now, audit) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if self.forget(audit).is_some() {
            effects.push(Effect::Answer {
                audit,
                outcome: ContentVerdict::parse_fail_closed(raw_reply).outcome(),
            });
        }
        self.apply(now, released.events, approver, &mut effects);
        effects
    }

    /// Takes the auditor's raw reply for a running audit.
    ///
    /// A reply for an audit that is not running is ignored: the audit was
    /// shed, timed out, answered already, or lost its slot and will be sent
    /// again. So is a reply for a content item: an auditor's `aligned` says
    /// nothing about content.
    pub fn verdict(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        raw_reply: &str,
        approver: ApproverState,
    ) -> Vec<Effect> {
        if !self
            .held
            .get(&audit)
            .is_some_and(|held| held.running && matches!(held.work, Work::Action { .. }))
        {
            return Vec::new();
        }
        let Ok(released) = self.capacity.complete(now, audit) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if let Some(held) = self.forget(audit) {
            let verdict = AuditorResponse::parse_fail_closed(raw_reply).verdict;
            let outcome = apply_audit_verdict(verdict);
            match held.phase {
                CallPhase::Waiting | CallPhase::AwaitingTicket => {
                    effects.push(Effect::Answer { audit, outcome });
                }
                CallPhase::Ticketed(ticket) => {
                    // An unknown ticket has expired and been pruned. Its
                    // caller can no longer redeem it, and the taint of the
                    // verdict is still owed to the tree.
                    let state = self
                        .tickets
                        .record_verdict(&At(now), &ticket, verdict)
                        .unwrap_or(PendingTicketState::Voided);
                    effects.push(Effect::TicketResolved {
                        ticket,
                        txn: held.txn,
                        state,
                        taint: outcome.taint_delta,
                    });
                }
            }
        }
        self.apply(now, released.events, approver, &mut effects);
        effects
    }

    /// Reports that the auditor failed on a running audit and no reply will
    /// come. The call is answered as a deep-path outage (`INS-184..186`).
    pub fn failed(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        approver: ApproverState,
    ) -> Vec<Effect> {
        if !self.held.get(&audit).is_some_and(|held| held.running) {
            return Vec::new();
        }
        let Ok(released) = self.capacity.cancel(now, audit) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        self.end_without_verdict(now, audit, approver, &mut effects);
        self.apply(now, released.events, approver, &mut effects);
        effects
    }

    /// Withdraws the audit of a call that went away before it was answered.
    /// An audit whose call holds a ticket is not withdrawn: the ticket still
    /// needs its verdict.
    pub fn withdraw(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        approver: ApproverState,
    ) -> Vec<Effect> {
        let Some(held) = self.held.get(&audit) else {
            return Vec::new();
        };
        if matches!(held.phase, CallPhase::Ticketed(_)) {
            return Vec::new();
        }
        let Ok(released) = self.capacity.cancel(now, audit) else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if self.forget(audit).is_some_and(|held| held.running) {
            effects.push(Effect::Stop(audit));
        }
        self.apply(now, released.events, approver, &mut effects);
        effects
    }

    /// Applies the deadlines as of `now`. Call it on a timer finer than the
    /// inline deadline.
    #[must_use = "the effects answer calls whose deadline passed"]
    pub fn tick(&mut self, now: UnixMillis, approver: ApproverState) -> Vec<Effect> {
        let events = self.capacity.expire(now);
        let mut effects = Vec::new();
        self.apply(now, events, approver, &mut effects);
        effects
    }

    /// Mints and stores the pending ticket of a call that is to be answered
    /// `audit_pending` ([`CallState::Pending`] or [`Effect::Pending`]).
    ///
    /// The ticket is bound to the transaction the audit began for and lives
    /// for the scheduler's pending life. `request_bytes` must be the bytes
    /// whose digest the audit began with.
    ///
    /// # Errors
    /// Returns an [`IssueError`] and changes nothing when the audit is not
    /// waiting for a ticket, the bytes are another request's, or the ticket
    /// cannot be minted from them.
    pub fn issue_ticket(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        ticket_id: TicketId,
        request_bytes: Vec<u8>,
        approver: ApproverState,
    ) -> Result<TicketAnswer, IssueError> {
        let held = self
            .held
            .get(&audit)
            .filter(|held| held.phase == CallPhase::AwaitingTicket)
            .ok_or(IssueError::NotPending)?;
        let Work::Action { request_digest, .. } = &held.work else {
            // A content item has no call to retry and so no ticket.
            return Err(IssueError::NotPending);
        };
        if sha256(&request_bytes) != *request_digest {
            return Err(IssueError::OtherRequest);
        }
        let ticket = PendingAuditTicket::mint(
            ticket_id.clone(),
            held.txn.clone(),
            request_bytes,
            now,
            self.capacity.config().pending_ttl,
        )
        .map_err(IssueError::Mint)?;
        let high_impact = held.high_impact;
        match self.tickets.insert(&At(now), ticket) {
            Ok(()) => {
                if let Some(held) = self.held.get_mut(&audit) {
                    held.phase = CallPhase::Ticketed(ticket_id.clone());
                }
                Ok(TicketAnswer::Issued(ticket_id))
            }
            Err(cause) => {
                // No ticket can carry the verdict, so nobody would read it.
                let mut effects = Vec::new();
                let released = self.capacity.cancel(now, audit);
                if self.forget(audit).is_some_and(|held| held.running) {
                    effects.push(Effect::Stop(audit));
                }
                if let Ok(released) = released {
                    self.apply(now, released.events, approver, &mut effects);
                }
                Ok(TicketAnswer::Refused {
                    outcome: Self::turned_away(high_impact, approver),
                    cause,
                    effects,
                })
            }
        }
    }

    /// Redeems a ticket on the caller's retry (`INS-177..181`). The caller
    /// has run the token, revocation and policy checks again and passes
    /// their result.
    ///
    /// # Errors
    /// Returns the store's [`RouterError`]: unknown ticket, another
    /// transaction's ticket, expired, or not redeemable.
    pub fn redeem(
        &mut self,
        now: UnixMillis,
        ticket: &TicketId,
        caller_txn: &Txn,
        retry_check: RetryPolicyCheck,
    ) -> Result<TicketRedemption, RouterError> {
        self.tickets
            .redeem(&At(now), ticket, caller_txn, retry_check)
    }

    /// The outcome of a call the deep path cannot audit. A high-impact call
    /// goes to approval or gets `503`. Any other call goes on with the fast
    /// path only and a tainted tree. Neither is a pass.
    const fn turned_away(high_impact: bool, approver: ApproverState) -> DeepPathOutcome {
        if high_impact {
            handle_deep_path_outage(true, approver.configured, approver.queue_has_room)
        } else {
            handle_inline_timeout_or_shed()
        }
    }

    fn forget(&mut self, audit: AuditId) -> Option<Held> {
        let held = self.held.remove(&audit)?;
        self.held_view_bytes = self.held_view_bytes.saturating_sub(held.view_bytes);
        Some(held)
    }

    /// Ends an audit that will have no verdict: its call is answered as an
    /// outage, or its ticket goes to approval where an approver can take it.
    fn end_without_verdict(
        &mut self,
        now: UnixMillis,
        audit: AuditId,
        approver: ApproverState,
        effects: &mut Vec<Effect>,
    ) {
        let Some(held) = self.forget(audit) else {
            return;
        };
        match held.phase {
            CallPhase::Waiting | CallPhase::AwaitingTicket => effects.push(Effect::Answer {
                audit,
                outcome: Self::turned_away(held.high_impact, approver),
            }),
            CallPhase::Ticketed(ticket) => {
                // With no verdict the ticket can go to a person or nowhere.
                // It never becomes redeemable.
                let promoted = approver.configured
                    && approver.queue_has_room
                    && self
                        .tickets
                        .record_verdict(&At(now), &ticket, AuditVerdict::Unsure)
                        == Ok(PendingTicketState::PromotedToApproval);
                effects.push(if promoted {
                    Effect::TicketResolved {
                        ticket,
                        txn: held.txn,
                        state: PendingTicketState::PromotedToApproval,
                        taint: TaintFlags::CLEAN,
                    }
                } else {
                    Effect::TicketStranded {
                        ticket,
                        txn: held.txn,
                    }
                });
            }
        }
    }

    /// Turns the scheduler's events into effects.
    fn apply(
        &mut self,
        now: UnixMillis,
        events: Vec<CapacityEvent>,
        approver: ApproverState,
        effects: &mut Vec<Effect>,
    ) {
        for event in events {
            match event {
                CapacityEvent::Start(audit) => {
                    if let Some(held) = self.held.get_mut(&audit) {
                        held.running = true;
                        effects.push(held.work.start(audit));
                    }
                }
                CapacityEvent::Preempted(audit) => {
                    if let Some(held) = self.held.get_mut(&audit) {
                        held.running = false;
                        effects.push(Effect::Stop(audit));
                    }
                }
                CapacityEvent::Shed { id, .. } => {
                    if let Some(held) = self.forget(id) {
                        if held.running {
                            effects.push(Effect::Stop(id));
                        }
                        effects.push(Effect::Answer {
                            audit: id,
                            outcome: handle_inline_timeout_or_shed(),
                        });
                    }
                }
                CapacityEvent::Pending(audit) => {
                    if let Some(held) = self.held.get_mut(&audit)
                        && held.phase == CallPhase::Waiting
                        && matches!(held.work, Work::Action { .. })
                    {
                        held.phase = CallPhase::AwaitingTicket;
                        effects.push(Effect::Pending(audit));
                    }
                }
                CapacityEvent::TimedOut(audit) => {
                    effects.push(Effect::Stop(audit));
                    self.end_without_verdict(now, audit, approver, effects);
                }
                CapacityEvent::Abandoned(audit) => {
                    self.end_without_verdict(now, audit, approver, effects);
                }
            }
        }
    }
}

/// The bytes of text a view holds.
fn view_bytes(view: &AuditorView) -> usize {
    let turns = view.goal_turns.iter().map(|turn| turn.text.len());
    let purpose = view.approved_purpose.iter().map(String::len);
    let args = view.arg_zones.keys().map(String::len);
    let sources = view.read_sources.iter().map(|source| source.source.len());
    turns
        .chain(purpose)
        .chain(args)
        .chain(sources)
        .fold(view.tool.as_str().len(), usize::saturating_add)
}
