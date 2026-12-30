//! Only the mint creates a place to collect outcome observations. The operation
//! ID remains spent after settlement, but the observations do not.

use tatarus_core::{Outcome, Sha256Digest, SpiffeId};
use tatarus_token::TotalKey;
use tatarus_wal::client::MAX_REPLICAS;
use tatarus_wal::reconcile::Attested;
use tatarus_wal::statement::DispatchOutcome;

use super::{OutcomeRegistration, TokenService, TransactionalStore};

/// Pin the read mode of the intent at mint time. An outcome can arrive well
/// after the service has forgotten the original intent.
pub(super) struct ReservedOperation {
    pub(super) keys: Vec<TotalKey>,
    votes: Votes,
}

enum Votes {
    Direct,
    Waiting(usize),
    Collecting(Box<Pending>),
    Contradicted,
    Settled,
}

impl ReservedOperation {
    pub(super) fn new(keys: Vec<TotalKey>, quorum: Option<usize>) -> Self {
        Self {
            keys,
            votes: quorum.map_or(Votes::Direct, Votes::Waiting),
        }
    }

    pub(super) fn finish(&mut self) {
        // Preserve the single reader's existing idempotent replay behaviour.
        if !matches!(self.votes, Votes::Direct) {
            self.votes = Votes::Settled;
        }
    }
}

/// A first report of Unknown and its subsequent resolution can be in
/// flight on different feeds at the same time. Never pool their witnesses.
struct Pending {
    quorum: usize,
    unknown: Option<Ballot>,
    terminal: Option<Ballot>,
}

struct Ballot {
    outcome: Outcome,
    digest: Sha256Digest,
    /// Drop the identities as soon as the record has its quorum.
    replicas: Option<Vec<SpiffeId>>,
}

impl Pending {
    /// Only two distinct records can move a reservation: an optional Unknown
    /// and a final outcome. Conflicting final records, or an assertion that
    /// an already sent call was never sent, leave the debit in place.
    fn observe(
        &mut self,
        outcome: Outcome,
        digest: Sha256Digest,
        replica: &SpiffeId,
    ) -> Result<bool, OutcomeRegistration> {
        let slot = match outcome {
            Outcome::Unknown => {
                if self
                    .terminal
                    .as_ref()
                    .is_some_and(|record| record.outcome == Outcome::NotSent)
                {
                    return Err(OutcomeRegistration::Contradicted);
                }
                &mut self.unknown
            }
            Outcome::NotSent if self.unknown.is_some() => {
                return Err(OutcomeRegistration::Contradicted);
            }
            Outcome::NotSent | Outcome::Committed | Outcome::Rejected => &mut self.terminal,
        };
        let ballot = slot.get_or_insert_with(|| Ballot {
            outcome,
            digest,
            replicas: Some(Vec::new()),
        });
        if ballot.digest != digest || ballot.outcome != outcome {
            return Err(OutcomeRegistration::Contradicted);
        }
        let Some(replicas) = &mut ballot.replicas else {
            return Ok(false);
        };
        if replicas.contains(replica) {
            return Ok(false);
        }
        replicas.push(replica.clone());
        if replicas.len() < self.quorum {
            return Ok(false);
        }
        ballot.replicas = None;
        Ok(true)
    }
}

impl TokenService {
    /// The feed supplies the authenticated replica identity independently
    /// of the writer that signed the record.
    pub(crate) fn register_replica_outcome(
        &mut self,
        outcome: &Attested<DispatchOutcome>,
        replica: &SpiffeId,
        quorum: usize,
    ) -> Option<OutcomeRegistration> {
        self.store.observe_outcome(
            outcome.statement(),
            Some((outcome.digest(), replica, quorum)),
        )
    }
}

impl TransactionalStore {
    pub(super) fn observe_outcome(
        &mut self,
        statement: &DispatchOutcome,
        witness: Option<(Sha256Digest, &SpiffeId, usize)>,
    ) -> Option<OutcomeRegistration> {
        let Some(reserved) = self.reserved_ops.get_mut(&statement.operation_id) else {
            return Some(OutcomeRegistration::NoReservation);
        };
        let Some((digest, replica, quorum)) = witness else {
            return Some(if matches!(reserved.votes, Votes::Direct) {
                self.apply_outcome(statement)
            } else {
                OutcomeRegistration::Contradicted
            });
        };
        if !(2..=MAX_REPLICAS).contains(&quorum) {
            return Some(OutcomeRegistration::Contradicted);
        }
        if matches!(reserved.votes, Votes::Waiting(expected) if expected == quorum) {
            reserved.votes = Votes::Collecting(Box::new(Pending {
                quorum,
                unknown: None,
                terminal: None,
            }));
        }
        let pending = match &mut reserved.votes {
            Votes::Collecting(votes) if votes.quorum == quorum => votes,
            Votes::Settled => return Some(OutcomeRegistration::NoReservation),
            Votes::Waiting(_) | Votes::Collecting(_) | Votes::Direct | Votes::Contradicted => {
                return Some(OutcomeRegistration::Contradicted);
            }
        };
        match pending.observe(statement.outcome, digest, replica) {
            Ok(true) => Some(self.apply_outcome(statement)),
            Ok(false) => None,
            Err(conflict) => {
                reserved.votes = Votes::Contradicted;
                Some(conflict)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{OperationId, UnixMillis};
    use tatarus_token::{Holder, LimitId, Reservation, Standing, Version};
    use tatarus_wal::statement::Resolution;

    const CONFLICT: Option<OutcomeRegistration> = Some(OutcomeRegistration::Contradicted);
    const RELEASED: Option<OutcomeRegistration> =
        Some(OutcomeRegistration::Applied { counts: false });
    const COUNTED: Option<OutcomeRegistration> =
        Some(OutcomeRegistration::Applied { counts: true });

    fn peer(n: usize) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://dev.example/ns/system/sa/wal-{n}")).unwrap()
    }

    fn record(outcome: Outcome) -> DispatchOutcome {
        DispatchOutcome {
            operation_id: OperationId::parse("op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001").unwrap(),
            node: SpiffeId::parse("spiffe://dev.example/ns/gateway/sa/engine").unwrap(),
            time: UnixMillis(1_800_000_000_000),
            outcome,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }
    }

    fn reserve(quorum: Option<usize>) -> TransactionalStore {
        let mut store = TransactionalStore::default();
        let call = record(Outcome::Unknown);
        let keys = ["user", "agent"].map(|name| TotalKey {
            limit: LimitId::parse(name).unwrap(),
            holder: Holder::Overall,
        });
        for key in &keys {
            let row = Reservation {
                operation: call.operation_id.clone(),
                amount: 300,
                at: call.time,
                standing: Standing::Reserved,
            };
            store.totals.insert(key.clone(), (vec![row], Version(1)));
        }
        store.reserved_ops.insert(
            call.operation_id,
            ReservedOperation::new(keys.into(), quorum),
        );
        store
    }

    fn observe(
        store: &mut TransactionalStore,
        statement: &DispatchOutcome,
        digest: u8,
        replica: usize,
        quorum: usize,
    ) -> Option<OutcomeRegistration> {
        let digest = Sha256Digest::from_bytes([digest; 32]);
        store.observe_outcome(statement, Some((digest, &peer(replica), quorum)))
    }

    fn assert_totals(store: &TransactionalStore, expected: Standing) {
        assert_eq!(store.totals.len(), 2);
        for (rows, _) in store.totals.values() {
            if expected == Standing::Released {
                assert!(rows.is_empty());
            } else {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].standing, expected);
            }
        }
    }

    #[test]
    fn only_a_mint_opens_a_ballot_and_settlement_drops_it() {
        let mut store = TransactionalStore::default();
        let call = record(Outcome::NotSent);
        let ignored = Some(OutcomeRegistration::NoReservation);
        assert_eq!(observe(&mut store, &call, 1, 1, 2), ignored);
        assert!(store.reserved_ops.is_empty());

        let mut store = reserve(Some(2));
        for _ in 0..10 {
            assert_eq!(observe(&mut store, &call, 1, 1, 2), None);
        }
        assert_totals(&store, Standing::Reserved);
        assert_eq!(observe(&mut store, &call, 1, 2, 2), RELEASED);
        assert_eq!(observe(&mut store, &call, 1, 3, 2), ignored);
        assert!(matches!(
            store.reserved_ops[&call.operation_id].votes,
            Votes::Settled
        ));
        assert_totals(&store, Standing::Released);
    }

    #[test]
    fn no_direct_or_smaller_quorum_override_and_no_votes_from_wrong_threshold() {
        let call = record(Outcome::Rejected);
        let mut store = reserve(Some(3));
        assert_eq!(observe(&mut store, &call, 1, 1, 3), None);
        for quorum in [0, 1, 2, 4, usize::MAX] {
            assert_eq!(observe(&mut store, &call, 1, 2, quorum), CONFLICT);
        }
        assert_eq!(store.observe_outcome(&call, None), CONFLICT);
        assert_eq!(observe(&mut store, &call, 1, 3, 3), None);
        assert_totals(&store, Standing::Reserved);
        assert_eq!(observe(&mut store, &call, 1, 2, 3), RELEASED);

        let mut direct = reserve(None);
        assert_eq!(observe(&mut direct, &call, 1, 1, 2), CONFLICT);
        assert_eq!(direct.observe_outcome(&call, None), RELEASED);
        assert_eq!(direct.observe_outcome(&call, None), RELEASED);
    }

    #[test]
    fn unknown_and_resolution_have_independent_witnesses_even_when_interleaved() {
        let unknown = record(Outcome::Unknown);
        for (outcome, expected, standing) in [
            (Outcome::Rejected, RELEASED, Standing::Released),
            (Outcome::Committed, COUNTED, Standing::Committed),
        ] {
            let mut store = reserve(Some(2));
            let mut resolution = record(outcome);
            resolution.resolved_by = Some(Resolution::StatusLookup);
            assert_eq!(observe(&mut store, &unknown, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &resolution, 2, 2, 2), None);
            assert_totals(&store, Standing::Reserved);
            assert_eq!(observe(&mut store, &unknown, 1, 2, 2), COUNTED);
            assert_eq!(observe(&mut store, &unknown, 1, 3, 2), None);
            assert_eq!(observe(&mut store, &resolution, 2, 2, 2), None);
            assert_totals(&store, Standing::Unknown);
            assert_eq!(observe(&mut store, &resolution, 2, 3, 2), expected);
            assert_totals(&store, standing);
            assert!(matches!(
                store.reserved_ops[&unknown.operation_id].votes,
                Votes::Settled
            ));
        }
    }

    #[test]
    fn contradictions_cannot_be_outvoted_even_by_replaying_the_first_record() {
        for (first, other) in [
            (Outcome::Rejected, Outcome::Rejected),
            (Outcome::Rejected, Outcome::Committed),
            (Outcome::Unknown, Outcome::NotSent),
            (Outcome::NotSent, Outcome::Unknown),
        ] {
            let mut store = reserve(Some(2));
            let call = record(first);
            assert_eq!(observe(&mut store, &call, 1, 1, 2), None);
            assert_eq!(observe(&mut store, &record(other), 2, 2, 2), CONFLICT);
            for replica in 2..=MAX_REPLICAS {
                assert_eq!(observe(&mut store, &call, 1, replica, 2), CONFLICT);
            }
            assert!(matches!(
                store.reserved_ops[&call.operation_id].votes,
                Votes::Contradicted
            ));
            assert_totals(&store, Standing::Reserved);
        }
    }
}
