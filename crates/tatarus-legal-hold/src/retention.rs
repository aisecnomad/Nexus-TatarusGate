//! The retention sweep: which records are past their period and not held.

use std::time::Duration;

use tatarus_core::{Subject, Txn, UnixMillis};

use crate::hold::HoldId;
use crate::register::LegalHoldRegister;

/// One day, for writing retention periods.
pub const DAY: Duration = Duration::from_secs(86_400);

/// The classes of record retention applies to, as the specification names
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RecordClass {
    /// A decision receipt.
    Receipt,
    /// An approval ticket or decision.
    Approval,
    /// The WebAuthn assertion behind an approval.
    ApprovalAssertion,
    /// A request log line.
    RequestLog,
}

/// How long each class is kept.
///
/// The defaults are the specification's: 400 days for receipts, approvals and
/// approval assertions, 30 days for request logs. A deployment that keeps
/// records longer sets longer periods; one that must keep them at least six
/// months must not set a period below that (OBS-Q16 leaves the floor open).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// How long receipts are kept.
    pub receipts: Duration,
    /// How long approvals are kept.
    pub approvals: Duration,
    /// How long approval assertions are kept.
    pub approval_assertions: Duration,
    /// How long request logs are kept.
    pub request_logs: Duration,
}

impl RetentionPolicy {
    /// The specification's defaults.
    pub const DEFAULT: Self = Self {
        receipts: Duration::from_secs(400 * 86_400),
        approvals: Duration::from_secs(400 * 86_400),
        approval_assertions: Duration::from_secs(400 * 86_400),
        request_logs: Duration::from_secs(30 * 86_400),
    };

    /// The period for a class.
    #[must_use]
    pub const fn period(&self, class: RecordClass) -> Duration {
        match class {
            RecordClass::Receipt => self.receipts,
            RecordClass::Approval => self.approvals,
            RecordClass::ApprovalAssertion => self.approval_assertions,
            RecordClass::RequestLog => self.request_logs,
        }
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// What the sweep needs to know about a stored record: whose it is, which
/// tree it belongs to, when it was written and what class it is. The store
/// keeps the record itself; the sweep only decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedRecord {
    /// The record's `sub`, when it has one.
    pub subject: Option<Subject>,
    /// The record's delegation tree, when it has one.
    pub txn: Option<Txn>,
    /// When the record was written.
    pub written_at: UnixMillis,
    /// Which retention period applies.
    pub class: RecordClass,
}

/// Why a record is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeepReason {
    /// The record's period has not run out.
    WithinRetention,
    /// The record is past its period, but this active hold names its subject
    /// or its tree.
    Held(HoldId),
}

/// What the sweep decides for one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// Past its period and not held: delete it. A backup that holds a copy
    /// expires with it (OBS-112).
    Delete,
    /// Keep it, for this reason.
    Keep(KeepReason),
}

impl Disposition {
    /// Whether the record is to be deleted.
    #[must_use]
    pub const fn is_delete(self) -> bool {
        matches!(self, Self::Delete)
    }
}

/// A retention sweep under one policy.
///
/// A record is deleted when its age at `now` is at least its class's period
/// and no active hold names its subject or its tree. A record within its
/// period is kept for that reason even if a hold also names it, so the
/// `Held` reason appears only where the hold is what keeps the record. Each
/// decision is two ordered-map lookups at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetentionSweep {
    policy: RetentionPolicy,
}

impl RetentionSweep {
    /// A sweep under `policy`.
    #[must_use]
    pub const fn new(policy: RetentionPolicy) -> Self {
        Self { policy }
    }

    /// The policy the sweep applies.
    #[must_use]
    pub const fn policy(&self) -> &RetentionPolicy {
        &self.policy
    }

    /// Decides one record.
    #[must_use]
    pub fn disposition(
        &self,
        register: &LegalHoldRegister,
        record: &RetainedRecord,
        now: UnixMillis,
    ) -> Disposition {
        let age = now.since(record.written_at);
        if age < self.policy.period(record.class) {
            return Disposition::Keep(KeepReason::WithinRetention);
        }
        let held = record
            .subject
            .as_ref()
            .and_then(|subject| register.holding_subject(subject))
            .or_else(|| {
                record
                    .txn
                    .as_ref()
                    .and_then(|txn| register.holding_tree(txn))
            });
        match held {
            Some(hold_id) => Disposition::Keep(KeepReason::Held(hold_id)),
            None => Disposition::Delete,
        }
    }

    /// Decides every record. The result is parallel to `records`: the
    /// disposition at index `i` is for the record at index `i`.
    #[must_use]
    pub fn plan(
        &self,
        register: &LegalHoldRegister,
        records: &[RetainedRecord],
        now: UnixMillis,
    ) -> Vec<Disposition> {
        records
            .iter()
            .map(|record| self.disposition(register, record, now))
            .collect()
    }
}

/// [`RetentionSweep::plan`] as a function: which of `records` to delete and
/// which to keep, under `policy`, given the holds in `register`, at `now`.
#[must_use]
pub fn retention_filter(
    register: &LegalHoldRegister,
    policy: &RetentionPolicy,
    records: &[RetainedRecord],
    now: UnixMillis,
) -> Vec<Disposition> {
    RetentionSweep::new(*policy).plan(register, records, now)
}
