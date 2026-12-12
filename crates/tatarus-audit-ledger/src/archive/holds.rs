//! Encrypted, signed legal-hold journal. A trusted service must supply the
//! current head independently of the backup, and serialize purges with writes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{
    KeyId, Namespace, OperationId, PersonId, Sha256Digest, Subject, Txn, UnixMillis,
};
use tatarus_crypto::{PublicKey, aead::SealingKey, dsse, sha256};

use super::Refused;

/// A hold order is never valid as a receipt or approval ticket.
pub const ORDER_TYPE: &str = "application/vnd.tatarusgate.audit.hold.v1+json";
const LIMITS: Limits = Limits::new(32_768, 12, 512);
pub(super) const MAX_SIGNING_AGE: Duration = Duration::from_secs(300);

/// Whether the case starts or ends protection of its entire stated scope.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Begin protection. A closed case ID cannot be reused.
    Place,
    /// End precisely this case, keeping overlapping cases in force.
    Lift,
}

/// Signed, exact scope. A record matches on either subject or tree.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    /// Opaque subjects.
    pub subjects: BTreeSet<Subject>,
    /// Delegation trees.
    pub trees: BTreeSet<Txn>,
}

/// Sign the canonical payload with independently enrolled tenant reviewers.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    /// Tenant of both the case and its pinned reviewer roster.
    pub tenant: Namespace,
    /// Stable case ID.
    pub case: OperationId,
    /// Place or lift.
    pub action: Action,
    /// Exact subjects and trees protected under this case.
    pub targets: Targets,
    /// SHA-256 of the previous sealed receipt, absent only at genesis.
    pub previous: Option<Sha256Digest>,
    /// Signed authoring time, valid for five minutes.
    pub issued_at: UnixMillis,
}

/// One key from a tenant's independent compliance directory. No console
/// role implicitly authorizes holds. Key rotation must preserve old records.
pub struct Reviewer {
    /// Tenant in which this person has the compliance reviewer role.
    pub tenant: Namespace,
    /// Stable identity, shared across all keys belonging to this person.
    pub person: PersonId,
    /// Public verification key.
    pub key: PublicKey,
    /// Inclusive start of the authorization.
    pub from: UnixMillis,
    /// Exclusive retirement time.
    pub until: UnixMillis,
}

/// Sealed independently from operational receipt objects. The signed order
/// contains the previous receipt digest and is retained in full for review.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    applied_at: UnixMillis,
    order: dsse::Envelope,
}

/// A freshly replayed authority, or one advanced by a confirmed atomic append.
pub struct Journal<'a> {
    pub(super) tenant: Namespace,
    keys: BTreeMap<KeyId, Reviewer>,
    key: &'a SealingKey,
    last: UnixMillis,
    pub(super) head: Option<Sha256Digest>,
    uncertain: bool,
    cases: BTreeMap<OperationId, Option<Targets>>,
}

/// A read under an independently checked durable head and trusted time.
pub struct Current<'a> {
    pub(super) journal: &'a Journal<'a>,
    pub(super) now: UnixMillis,
}

impl<'a> Journal<'a> {
    /// Reconstruct state from a complete immutable stream. Supply the
    /// independently retained head and clock high-water mark. Reads can
    /// advance the clock without appending a hold receipt. Never derive
    /// either value from the backup.
    ///
    /// # Errors
    /// Refuses missing authority, duplicate keys, truncation, incorrect
    /// sequencing, invalid signatures and unauthorized transitions.
    pub fn replay<'r>(
        tenant: Namespace,
        reviewers: Vec<Reviewer>,
        key: &'a SealingKey,
        expected: Option<Sha256Digest>,
        high_water: UnixMillis,
        receipts: impl IntoIterator<Item = &'r [u8]>,
    ) -> Result<Self, Refused> {
        let mut keys = BTreeMap::new();
        for reviewer in reviewers {
            if reviewer.tenant != tenant
                || reviewer.until <= reviewer.from
                || keys.insert(reviewer.key.key_id(), reviewer).is_some()
            {
                return Err(Refused);
            }
        }
        if keys.is_empty() || high_water <= UnixMillis::EPOCH {
            return Err(Refused);
        }
        let mut journal = Self {
            tenant,
            keys,
            key,
            head: None,
            last: UnixMillis::EPOCH,
            uncertain: false,
            cases: BTreeMap::new(),
        };
        for frame in receipts {
            if frame.len() > 33_000 {
                return Err(Refused);
            }
            let plain = key.open(&journal.aad()?, frame).map_err(|_| Refused)?;
            let receipt: Receipt = parse_as(&plain, &LIMITS).map_err(|_| Refused)?;
            let order = journal.validate(&receipt)?;
            journal.commit(order, receipt.applied_at, sha256(frame));
        }
        if journal.head != expected {
            return Err(Refused);
        }
        // Historical orders predate the latest read. Enforce the durable
        // floor only after validating the complete stream in its own order.
        journal.last = journal.last.max(high_water);
        Ok(journal)
    }

    fn aad(&self) -> Result<Vec<u8>, Refused> {
        canonical_bytes_of(&("tatarus/hold-receipt/v1", &self.tenant, self.head))
            .map_err(|_| Refused)
    }

    fn validate(&self, receipt: &Receipt) -> Result<Order, Refused> {
        let at = receipt.applied_at;
        if self.uncertain || at < self.last || receipt.order.payload_type != ORDER_TYPE {
            return Err(Refused);
        }
        let proof = dsse::verify(
            &receipt.order,
            &|id| self.keys.get(id).map(|r| r.key.clone()),
            8192,
        )
        .map_err(|_| Refused)?;
        let order: Order = parse_as(proof.payload(), &LIMITS).map_err(|_| Refused)?;
        if order.tenant != self.tenant
            || order.previous != self.head
            || order.issued_at <= UnixMillis::EPOCH
            || order.issued_at > at
            || at >= order.issued_at.plus(MAX_SIGNING_AGE)
            || (order.targets.subjects.is_empty() && order.targets.trees.is_empty())
            || canonical_bytes_of(&order).map_err(|_| Refused)? != proof.payload()
        {
            return Err(Refused);
        }
        let people: BTreeSet<_> = proof
            .signers()
            .iter()
            .filter_map(|id| self.keys.get(id))
            .filter(|r| r.from <= order.issued_at && at < r.until)
            // Match the trust statement quorum rule (TG-AUD-098).
            .map(|r| r.person.as_str().to_ascii_lowercase())
            .collect();
        // Two keys belonging to a single person never authorize release.
        let required = match order.action {
            Action::Place => 1,
            Action::Lift => 2,
        };
        if people.len() < required {
            return Err(Refused);
        }
        match (order.action, self.cases.get(&order.case)) {
            (Action::Place, None) => Ok(order),
            (Action::Lift, Some(Some(targets))) if targets == &order.targets => Ok(order),
            _ => Err(Refused),
        }
    }

    fn commit(&mut self, order: Order, at: UnixMillis, head: Sha256Digest) {
        self.cases.insert(
            order.case,
            (order.action == Action::Place).then_some(order.targets),
        );
        self.head = Some(head);
        self.last = at;
    }

    /// Apply only after an atomic comparison of the previous head and a
    /// durable append of the exact ciphertext with its new digest. The
    /// backing store must never accept two successors to the same head.
    ///
    /// # Errors
    /// Rejects invalid orders. On any ambiguous append, this instance stops
    /// serving even reads. Replay from the durable writer before retrying.
    pub fn apply(
        &mut self,
        signed: &[u8],
        at: UnixMillis,
        compare_append: impl FnOnce(Option<Sha256Digest>, &[u8], Sha256Digest) -> Result<(), Refused>,
    ) -> Result<Sha256Digest, Refused> {
        let receipt = Receipt {
            order: parse_as(signed, &LIMITS).map_err(|_| Refused)?,
            applied_at: at,
        };
        let order = self.validate(&receipt)?;
        let plain = canonical_bytes_of(&receipt).map_err(|_| Refused)?;
        // An accepted record must fit the same decoder on recovery.
        parse_as::<Receipt>(&plain, &LIMITS).map_err(|_| Refused)?;
        let sealed = self.key.seal(&self.aad()?, &plain).map_err(|_| Refused)?;
        let head = sha256(&sealed);
        self.uncertain = true;
        compare_append(self.head, &sealed, head)?;
        self.commit(order, at, head);
        self.uncertain = false;
        Ok(head)
    }

    /// Check the independent head at the start of a retention transaction.
    ///
    /// # Errors
    /// A stale replica, unresolved append or regressed clock cannot authorize
    /// restoration or deletion.
    pub fn current(
        &mut self,
        head: Option<Sha256Digest>,
        now: UnixMillis,
    ) -> Result<Current<'_>, Refused> {
        if self.uncertain || self.head != head || now < self.last {
            return Err(Refused);
        }
        self.last = now;
        Ok(Current { journal: self, now })
    }

    pub(super) fn covers(&self, case: &OperationId, subject: &Subject, tree: &Txn) -> bool {
        self.cases
            .get(case)
            .and_then(Option::as_ref)
            .is_some_and(|t| t.subjects.contains(subject) || t.trees.contains(tree))
    }

    pub(super) fn matches(&self, subject: &Subject, tree: &Txn) -> bool {
        self.cases
            .values()
            .flatten()
            .any(|t| t.subjects.contains(subject) || t.trees.contains(tree))
    }
}
